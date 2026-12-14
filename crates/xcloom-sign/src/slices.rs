use crate::bundle::bundle_main_executable;
use crate::material::CS_LINKER_SIGNED;
use plist::{Dictionary, Value};
use sha1::Sha1;
use sha2::Digest;
use std::fs;
use std::path::Path;
use xcloom_core::macho::{
    parse_macho_load_commands, CSMAGIC_EMBEDDED_SIGNATURE, CSSLOT_CODEDIRECTORY,
    CSSLOT_DER_ENTITLEMENTS, CSSLOT_ENTITLEMENTS, FAT_MAGIC, FAT_MAGIC_64, LC_CODE_SIGNATURE,
    LC_UUID, MH_CIGAM, MH_CIGAM_64, MH_MAGIC, MH_MAGIC_64,
};

pub(crate) const CPU_TYPE_ARM64: u32 = 0x0100_000c;
pub(crate) const CPU_SUBTYPE_ARM64E: u32 = 2;

/// `(cputype, cpusubtype)` of a thin Mach-O slice header (either byte order).
pub(crate) fn slice_cpu(slice: &[u8]) -> (u32, u32) {
    if slice.len() < 12 {
        return (0, 0);
    }
    let rd = |b: &[u8], le: bool| {
        let a: [u8; 4] = b.try_into().unwrap();
        if le {
            u32::from_le_bytes(a)
        } else {
            u32::from_be_bytes(a)
        }
    };
    match u32::from_be_bytes(slice[0..4].try_into().unwrap()) {
        MH_CIGAM_64 | MH_CIGAM => (rd(&slice[4..8], true), rd(&slice[8..12], true)),
        MH_MAGIC_64 | MH_MAGIC => (rd(&slice[4..8], false), rd(&slice[8..12], false)),
        _ => (0, 0),
    }
}

/// The slice codesign treats as "the" code of a universal binary on an Apple silicon host
/// (`Architecture::local()` best match): arm64e, then arm64, else the first slice. Used for the
/// `cdhash` key of nested code, the reported cdhash, and the default identifier's unique suffix,
/// so the output does not depend on the machine XCLoom runs on.
pub(crate) fn preferred_slice_index(cpus: &[(u32, u32)]) -> usize {
    cpus.iter()
        .position(|&(t, s)| t == CPU_TYPE_ARM64 && (s & 0x00ff_ffff) == CPU_SUBTYPE_ARM64E)
        .or_else(|| cpus.iter().position(|&(t, _)| t == CPU_TYPE_ARM64))
        .unwrap_or(0)
}

/// Architecture slices of a thin or universal Mach-O, best effort (malformed input yields fewer
/// or no slices; the verifier does the strict parsing).
pub(crate) fn macho_slices_lenient(raw: &[u8]) -> Vec<&[u8]> {
    if raw.len() < 8 {
        return Vec::new();
    }
    let magic = u32::from_be_bytes(raw[0..4].try_into().unwrap());
    let (entry, is64) = match magic {
        FAT_MAGIC => (20usize, false),
        FAT_MAGIC_64 => (32usize, true),
        MH_CIGAM_64 | MH_CIGAM | MH_MAGIC_64 | MH_MAGIC => return vec![raw],
        _ => return Vec::new(),
    };
    let nfat = u32::from_be_bytes(raw[4..8].try_into().unwrap()) as usize;
    let mut out = Vec::new();
    for i in 0..nfat.min(64) {
        let p = 8 + i * entry;
        if p + entry > raw.len() {
            break;
        }
        let (off, sz) = if is64 {
            (
                u64::from_be_bytes(raw[p + 8..p + 16].try_into().unwrap()) as usize,
                u64::from_be_bytes(raw[p + 16..p + 24].try_into().unwrap()) as usize,
            )
        } else {
            (
                u32::from_be_bytes(raw[p + 8..p + 12].try_into().unwrap()) as usize,
                u32::from_be_bytes(raw[p + 12..p + 16].try_into().unwrap()) as usize,
            )
        };
        if let Some(s) = off.checked_add(sz).and_then(|end| raw.get(off..end)) {
            out.push(s);
        }
    }
    out
}

pub(crate) fn preferred_slice(raw: &[u8]) -> Option<&[u8]> {
    let slices = macho_slices_lenient(raw);
    let cpus: Vec<_> = slices.iter().map(|s| slice_cpu(s)).collect();
    slices.get(preferred_slice_index(&cpus)).copied()
}

/// (CodeDirectory, XML entitlements payload, DER entitlements payload) of one slice's signature.
pub(crate) type SignatureBlobs<'a> = (&'a [u8], Option<&'a [u8]>, Option<&'a [u8]>);

/// Blobs of the embedded signature of one slice.
pub(crate) fn slice_signature_blobs(slice: &[u8]) -> Option<SignatureBlobs<'_>> {
    let (hdr, cmds) = parse_macho_load_commands(slice).ok()?;
    if hdr.big_endian {
        return None;
    }
    let lc = cmds.iter().find(|c| c.cmd == LC_CODE_SIGNATURE)?.data;
    let doff = u32::from_le_bytes(lc.get(8..12)?.try_into().ok()?) as usize;
    let dsz = u32::from_le_bytes(lc.get(12..16)?.try_into().ok()?) as usize;
    let sb = slice.get(doff..doff.checked_add(dsz)?)?;
    if u32::from_be_bytes(sb.get(0..4)?.try_into().ok()?) != CSMAGIC_EMBEDDED_SIGNATURE {
        return None;
    }
    let count = u32::from_be_bytes(sb.get(8..12)?.try_into().ok()?) as usize;
    let (mut cd, mut xml, mut der) = (None, None, None);
    for i in 0..count.min(64) {
        let idx = sb.get(12 + i * 8..20 + i * 8)?;
        let stype = u32::from_be_bytes(idx[0..4].try_into().ok()?);
        let soff = u32::from_be_bytes(idx[4..8].try_into().ok()?) as usize;
        let slen = u32::from_be_bytes(sb.get(soff + 4..soff + 8)?.try_into().ok()?) as usize;
        let blob = sb.get(soff..soff.checked_add(slen)?)?;
        if blob.len() < 8 {
            continue;
        }
        match stype {
            CSSLOT_CODEDIRECTORY => cd = Some(blob),
            CSSLOT_ENTITLEMENTS => xml = Some(&blob[8..]),
            CSSLOT_DER_ENTITLEMENTS => der = Some(&blob[8..]),
            _ => {}
        }
    }
    Some((cd?, xml, der))
}

/// `true` when the Mach-O file at `path` carries a real code signature in any slice, as opposed
/// to none or only the ad-hoc one the linker writes (`CS_LINKER_SIGNED`), which seals no
/// resources and is regenerated by tools such as `strip`.
pub fn has_real_code_signature(path: &Path) -> bool {
    let Ok(raw) = fs::read(path) else {
        return false;
    };
    macho_slices_lenient(&raw).iter().any(|s| {
        slice_signature_blobs(s)
            .and_then(|(cd, _, _)| cd.get(12..16))
            .is_some_and(|f| u32::from_be_bytes(f.try_into().unwrap()) & CS_LINKER_SIGNED == 0)
    })
}

/// Identifier of an existing real (not linker-generated) signature of a Mach-O file.
pub(crate) fn existing_signature_identifier(raw: &[u8]) -> Option<String> {
    let (cd, _, _) = slice_signature_blobs(preferred_slice(raw)?)?;
    let flags = u32::from_be_bytes(cd.get(12..16)?.try_into().ok()?);
    if flags & CS_LINKER_SIGNED != 0 {
        return None;
    }
    let ident_off = u32::from_be_bytes(cd.get(20..24)?.try_into().ok()?) as usize;
    let ident = cd
        .get(ident_off..)?
        .split(|&b| b == 0)
        .next()
        .and_then(|s| std::str::from_utf8(s).ok())?;
    (!ident.is_empty()).then(|| ident.to_string())
}

/// codesign's default identifier for a Mach-O without an Info.plist: the file name without its
/// last extension (`libKit.dylib` -> `libKit`); when signing ad-hoc and that has no `.`, `-` plus
/// the hex of the binary's identification (`"UUID"` + `LC_UUID` of the preferred slice, or SHA-1
/// of its header and load commands without one), so ad-hoc tools named alike stay distinct.
pub(crate) fn default_macho_identifier(path: &Path, raw: &[u8], adhoc: bool) -> String {
    let name = path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("binary")
        .to_string();
    if !adhoc || name.contains('.') {
        return name;
    }
    let Some(slice) = preferred_slice(raw) else {
        return name;
    };
    let Ok((hdr, cmds)) = parse_macho_load_commands(slice) else {
        return name;
    };
    if hdr.big_endian {
        return name;
    }
    let unique = match cmds
        .iter()
        .find(|c| c.cmd == LC_UUID)
        .map(|c| c.data)
        .filter(|c| c.len() == 24)
    {
        Some(c) => [b"UUID".as_slice(), &c[8..24]].concat(),
        None => {
            let raw_cmds = &slice[hdr.header_size..hdr.header_size + hdr.sizeofcmds as usize];
            let mut h = Sha1::new();
            h.update(&slice[..28.min(hdr.header_size)]);
            h.update(raw_cmds);
            h.finalize().to_vec()
        }
    };
    format!("{name}-{}", hex::encode(unique))
}

/// Entitlements embedded in the current signature of a code item (bundle: its main executable;
/// otherwise the Mach-O itself), read from the preferred slice. `None` when unsigned,
/// linker-signed, or signed without entitlements.
pub fn read_embedded_entitlements(item: &Path) -> Option<Dictionary> {
    let exe = if item.is_dir() {
        bundle_main_executable(item)?
    } else {
        item.to_path_buf()
    };
    let raw = fs::read(exe).ok()?;
    let (_, xml, der) = slice_signature_blobs(preferred_slice(&raw)?)?;
    let dict = match (xml, der) {
        (Some(x), _) => plist::from_bytes::<Value>(x).ok()?.into_dictionary()?,
        (None, Some(d)) => xcloom_core::macho::decode_der_entitlements_to_plist(d).ok()?,
        (None, None) => return None,
    };
    (!dict.is_empty()).then_some(dict)
}
