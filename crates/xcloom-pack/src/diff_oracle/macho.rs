//! Mach-O slice normalization, structural comparison, and `.dSYM` UUID parity checks for archive diffing.

use super::compare::{diff_plists_with_normalization, sha256_file, short_hex, DiffContext};
use super::{ArchiveDiffMismatch, NormalizedDifference, TreeEntryInfo};
use crate::archive::{bundle_executable, discover_executable_bundles};
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use xcloom_core::macho::{
    extract_macho_entitlements_section, macho_file_archs, macho_file_build_versions,
    parse_macho_load_commands, parse_macho_structural_summary, parse_macho_uuids,
    MachoOrderedDylibLoad, MachoSliceStructure, MachoUuid, FAT_MAGIC, FAT_MAGIC_64,
    LC_CODE_SIGNATURE, LC_SEGMENT, LC_SEGMENT_64, LC_UUID, MH_BUNDLE, MH_CIGAM, MH_CIGAM_64,
    MH_DYLIB, MH_MAGIC, MH_MAGIC_64,
};

const MAX_MACHO_SIZEOFCMDS: u64 = 16 * 1024 * 1024;

/// One architecture slice of a Mach-O file, hashed with signature / UUID normalization.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MachoSliceDigest {
    arch: String,
    normalized: [u8; 32],
    uuid: Option<[u8; 16]>,
    signature: Option<[u8; 32]>,
}

fn slice_ranges(f: &mut fs::File, file_len: u64) -> Result<Vec<(u64, u64)>> {
    let mut hdr = [0u8; 8];
    f.seek(SeekFrom::Start(0))?;
    f.read_exact(&mut hdr)?;
    let magic_be = u32::from_be_bytes(hdr[0..4].try_into().unwrap());
    match magic_be {
        FAT_MAGIC | FAT_MAGIC_64 => {
            let is64 = magic_be == FAT_MAGIC_64;
            let nfat = u32::from_be_bytes(hdr[4..8].try_into().unwrap()) as usize;
            if nfat == 0 || nfat > 64 {
                bail!("invalid fat header (nfat_arch={nfat})");
            }
            let rec = if is64 { 32 } else { 20 };
            let mut table = vec![0u8; nfat * rec];
            f.read_exact(&mut table)?;
            let mut out = Vec::with_capacity(nfat);
            for i in 0..nfat {
                let r = &table[i * rec..(i + 1) * rec];
                let (off, size) = if is64 {
                    (
                        u64::from_be_bytes(r[8..16].try_into().unwrap()),
                        u64::from_be_bytes(r[16..24].try_into().unwrap()),
                    )
                } else {
                    (
                        u32::from_be_bytes(r[8..12].try_into().unwrap()) as u64,
                        u32::from_be_bytes(r[12..16].try_into().unwrap()) as u64,
                    )
                };
                if off.checked_add(size).is_none_or(|e| e > file_len) {
                    bail!("fat slice {i} exceeds file length");
                }
                out.push((off, size));
            }
            Ok(out)
        }
        _ => Ok(vec![(0, file_len)]),
    }
}

/// Hash `len` bytes of `f` starting at `start`, with `zero` ranges (absolute offsets) replaced
/// by zeros and trailing zero bytes dropped (signature alignment padding).
fn hash_range_normalized(
    f: &mut fs::File,
    start: u64,
    len: u64,
    zero: &[(u64, u64)],
) -> Result<[u8; 32]> {
    let mut h = Sha256::new();
    let mut pending_zeros: u64 = 0;
    let zbuf = [0u8; 4096];
    let flush_zeros = |h: &mut Sha256, n: &mut u64| {
        while *n > 0 {
            let k = (*n).min(zbuf.len() as u64) as usize;
            h.update(&zbuf[..k]);
            *n -= k as u64;
        }
    };
    f.seek(SeekFrom::Start(start))?;
    let mut buf = vec![0u8; 1 << 20];
    let mut pos = start;
    let end = start + len;
    while pos < end {
        let want = ((end - pos) as usize).min(buf.len());
        f.read_exact(&mut buf[..want])?;
        let chunk = &mut buf[..want];
        for &(zs, ze) in zero {
            let a = zs.max(pos);
            let b = ze.min(pos + want as u64);
            if a < b {
                chunk[(a - pos) as usize..(b - pos) as usize].fill(0);
            }
        }
        match chunk.iter().rposition(|&b| b != 0) {
            None => pending_zeros += want as u64,
            Some(last) => {
                flush_zeros(&mut h, &mut pending_zeros);
                h.update(&chunk[..=last]);
                pending_zeros = (want - last - 1) as u64;
            }
        }
        pos += want as u64;
    }
    Ok(h.finalize().into())
}

fn read_u32_endian(bytes: &[u8], big_endian: bool) -> u32 {
    let arr: [u8; 4] = bytes.try_into().unwrap();
    if big_endian {
        u32::from_be_bytes(arr)
    } else {
        u32::from_le_bytes(arr)
    }
}

/// Per-slice normalized digests of a Mach-O (thin or universal) file.
fn macho_slice_digests(path: &Path) -> Result<Vec<MachoSliceDigest>> {
    let mut f = fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let file_len = f.metadata()?.len();
    let mut out = Vec::new();
    for (soff, slen) in slice_ranges(&mut f, file_len)? {
        let mut mh = [0u8; 32];
        f.seek(SeekFrom::Start(soff))?;
        f.read_exact(&mut mh[..28])?;
        let magic_be = u32::from_be_bytes(mh[0..4].try_into().unwrap());
        let (is64, big_endian) = match magic_be {
            MH_MAGIC_64 => (true, true),
            MH_CIGAM_64 => (true, false),
            MH_MAGIC => (false, true),
            MH_CIGAM => (false, false),
            _ => bail!(
                "unsupported Mach-O magic 0x{magic_be:08x} in {}",
                path.display()
            ),
        };
        let hdr_len = if is64 {
            f.read_exact(&mut mh[28..32])?;
            32usize
        } else {
            28usize
        };
        let sizeofcmds = read_u32_endian(&mh[20..24], big_endian) as u64;
        if sizeofcmds > MAX_MACHO_SIZEOFCMDS || (hdr_len as u64) + sizeofcmds > slen {
            bail!("load commands exceed slice in {}", path.display());
        }
        let mut hdr_and_cmds = vec![0u8; hdr_len + sizeofcmds as usize];
        hdr_and_cmds[..hdr_len].copy_from_slice(&mh[..hdr_len]);
        f.read_exact(&mut hdr_and_cmds[hdr_len..])?;

        let (hdr, cmds) = parse_macho_load_commands(&hdr_and_cmds)
            .with_context(|| format!("parsing load commands in {}", path.display()))?;

        let mut zero: Vec<(u64, u64)> = Vec::new();
        let mut uuid = None;
        let mut sig_range: Option<(u64, u64)> = None;
        for lc in cmds {
            let abs = soff + lc.offset as u64;
            match lc.cmd {
                LC_UUID if lc.cmdsize >= 24 => {
                    uuid = Some(lc.data[8..24].try_into().unwrap());
                    zero.push((abs + 8, abs + 24));
                }
                LC_CODE_SIGNATURE if lc.cmdsize >= 16 => {
                    let dataoff = read_u32_endian(&lc.data[8..12], hdr.big_endian) as u64;
                    let datasize = read_u32_endian(&lc.data[12..16], hdr.big_endian) as u64;
                    zero.push((abs + 8, abs + 16));
                    if dataoff.saturating_add(datasize) <= slen {
                        sig_range = Some((dataoff, datasize));
                    }
                }
                // LC_SEGMENT_64 __LINKEDIT: vmsize / filesize grow with the signature
                LC_SEGMENT_64 if lc.cmdsize >= 72 && &lc.data[8..18] == b"__LINKEDIT" => {
                    zero.push((abs + 32, abs + 40));
                    zero.push((abs + 48, abs + 56));
                }
                // LC_SEGMENT __LINKEDIT (32-bit, e.g. arm64_32 watchOS)
                LC_SEGMENT if lc.cmdsize >= 56 && &lc.data[8..18] == b"__LINKEDIT" => {
                    zero.push((abs + 28, abs + 32));
                    zero.push((abs + 36, abs + 40));
                }
                _ => {}
            }
        }
        let (hash_len, signature) = match sig_range {
            Some((dataoff, datasize)) => (
                dataoff,
                Some(hash_range_normalized(
                    &mut f,
                    soff + dataoff,
                    datasize,
                    &[],
                )?),
            ),
            None => (slen, None),
        };
        let normalized = hash_range_normalized(&mut f, soff, hash_len, &zero)?;
        let cpusub = hdr.cpusubtype & 0x00ff_ffff;
        let arch = match (hdr.cputype, cpusub) {
            (0x0100_000c, 2) => "arm64e".to_string(),
            (0x0100_000c, _) => "arm64".to_string(),
            (0x0200_000c, _) => "arm64_32".to_string(),
            (0x0100_0007, _) => "x86_64".to_string(),
            (c, s) => format!("cpu{c:#x}/{s:#x}"),
        };
        out.push(MachoSliceDigest {
            arch,
            normalized,
            uuid,
            signature,
        });
    }
    Ok(out)
}

fn collect_dsym_uuids(archive_root: &Path) -> Result<(usize, BTreeSet<MachoUuid>)> {
    let dsyms_dir = archive_root.join("dSYMs");
    if !dsyms_dir.is_dir() {
        return Ok((0, BTreeSet::new()));
    }
    let mut count = 0usize;
    let mut uuids = BTreeSet::new();
    let mut entries: Vec<PathBuf> = fs::read_dir(&dsyms_dir)?
        .filter_map(|e| e.ok().map(|x| x.path()))
        .collect();
    entries.sort();
    for p in entries {
        if p.is_dir() && p.extension().and_then(|s| s.to_str()) == Some("dSYM") {
            count += 1;
            for u in parse_macho_uuids(&p)
                .with_context(|| format!("parsing dSYM UUIDs in {}", p.display()))?
            {
                uuids.insert(u);
            }
        }
    }
    Ok((count, uuids))
}

pub(super) fn verify_archive_dsym_uuid_parity(
    side_label: &str,
    archive_root: &Path,
    mismatches: &mut Vec<ArchiveDiffMismatch>,
) -> Result<usize> {
    let (dsym_count, dsym_uuids) = collect_dsym_uuids(archive_root)?;
    if dsym_count == 0 {
        return Ok(0);
    }
    let apps_root = archive_root.join("Products").join("Applications");
    for bundle in discover_executable_bundles(&apps_root) {
        let Some(exec_path) = bundle_executable(&bundle) else {
            continue;
        };
        let rel = exec_path
            .strip_prefix(archive_root)
            .unwrap_or(&exec_path)
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");
        let bin_uuids = parse_macho_uuids(&exec_path)
            .with_context(|| format!("parsing Mach-O UUIDs in {}", exec_path.display()))?;
        for bu in bin_uuids {
            if !dsym_uuids.contains(&bu) {
                mismatches.push(ArchiveDiffMismatch {
                    category: "dsym_uuid".to_string(),
                    path: rel.clone(),
                    detail: format!(
                        "{side_label} binary ({}) UUID {} has no matching .dSYM slice in dSYMs/",
                        bu.arch, bu.uuid
                    ),
                });
            }
        }
    }
    Ok(dsym_count)
}

fn is_host_build_dir_package_frameworks_rpath(rpath: &str) -> bool {
    rpath.starts_with('/') && rpath.ends_with("/PackageFrameworks")
}

fn compare_macho_structural_summaries(
    rel: &str,
    lhs_slices: &[MachoSliceStructure],
    rhs_slices: &[MachoSliceStructure],
    mismatches: &mut Vec<ArchiveDiffMismatch>,
    normalized: &mut Vec<NormalizedDifference>,
) {
    let l_by_arch: BTreeMap<&str, &MachoSliceStructure> =
        lhs_slices.iter().map(|s| (s.arch.as_str(), s)).collect();
    let r_by_arch: BTreeMap<&str, &MachoSliceStructure> =
        rhs_slices.iter().map(|s| (s.arch.as_str(), s)).collect();

    for (arch, ls) in &l_by_arch {
        let Some(rs) = r_by_arch.get(arch) else {
            continue; // arch difference is already reported under `macho_arch`
        };
        if ls.filetype != rs.filetype {
            mismatches.push(ArchiveDiffMismatch {
                category: "macho_load_commands".to_string(),
                path: rel.to_string(),
                detail: format!(
                    "{arch}: Mach-O filetype differs: lhs={} vs rhs={}",
                    ls.filetype, rs.filetype
                ),
            });
        }
        if (matches!(ls.filetype, MH_DYLIB | MH_BUNDLE) || rel.contains(".appex/"))
            && ls.is_app_extension_safe() != rs.is_app_extension_safe()
        {
            mismatches.push(ArchiveDiffMismatch {
                category: "macho_load_commands".to_string(),
                path: rel.to_string(),
                detail: format!(
                    "{arch}: MH_APP_EXTENSION_SAFE differs: lhs={} vs rhs={}",
                    ls.is_app_extension_safe(),
                    rs.is_app_extension_safe()
                ),
            });
        }
        if ls.id_dylib != rs.id_dylib {
            mismatches.push(ArchiveDiffMismatch {
                category: "macho_load_commands".to_string(),
                path: rel.to_string(),
                detail: format!(
                    "{arch}: LC_ID_DYLIB differs: lhs={:?} vs rhs={:?}",
                    ls.id_dylib, rs.id_dylib
                ),
            });
        }
        if ls.has_lc_main != rs.has_lc_main {
            mismatches.push(ArchiveDiffMismatch {
                category: "macho_load_commands".to_string(),
                path: rel.to_string(),
                detail: format!(
                    "{arch}: LC_MAIN presence differs: lhs={} vs rhs={}",
                    ls.has_lc_main, rs.has_lc_main
                ),
            });
        }

        let mut l_rpaths = Vec::new();
        for rp in &ls.rpaths {
            if is_host_build_dir_package_frameworks_rpath(rp) {
                normalized.push(NormalizedDifference {
                    kind: "xcode_build_dir_rpath".into(),
                    path: rel.to_string(),
                    detail: format!("{arch}: lhs ignored host PackageFrameworks rpath '{rp}'"),
                });
            } else {
                l_rpaths.push(rp.as_str());
            }
        }
        let mut r_rpaths = Vec::new();
        for rp in &rs.rpaths {
            if is_host_build_dir_package_frameworks_rpath(rp) {
                normalized.push(NormalizedDifference {
                    kind: "xcode_build_dir_rpath".into(),
                    path: rel.to_string(),
                    detail: format!("{arch}: rhs ignored host PackageFrameworks rpath '{rp}'"),
                });
            } else {
                r_rpaths.push(rp.as_str());
            }
        }
        if l_rpaths != r_rpaths {
            mismatches.push(ArchiveDiffMismatch {
                category: "macho_load_commands".to_string(),
                path: rel.to_string(),
                detail: format!("{arch}: LC_RPATH differs: lhs={l_rpaths:?} vs rhs={r_rpaths:?}"),
            });
        }

        if ls.dylib_loads != rs.dylib_loads {
            let l_set: BTreeSet<&MachoOrderedDylibLoad> = ls.dylib_loads.iter().collect();
            let r_set: BTreeSet<&MachoOrderedDylibLoad> = rs.dylib_loads.iter().collect();
            if l_set == r_set {
                normalized.push(NormalizedDifference {
                    kind: "macho_dylib_load_order".into(),
                    path: rel.to_string(),
                    detail: format!(
                        "{arch}: identical set of {} dylib load(s), different load-command order",
                        l_set.len()
                    ),
                });
            } else {
                let only_l: Vec<String> = l_set
                    .difference(&r_set)
                    .map(|d| format!("{}:{}", d.kind.as_str(), d.path))
                    .collect();
                let only_r: Vec<String> = r_set
                    .difference(&l_set)
                    .map(|d| format!("{}:{}", d.kind.as_str(), d.path))
                    .collect();
                mismatches.push(ArchiveDiffMismatch {
                    category: "macho_load_commands".to_string(),
                    path: rel.to_string(),
                    detail: format!(
                        "{arch}: dylib loads differ: only_lhs={only_l:?} only_rhs={only_r:?}"
                    ),
                });
            }
        }

        for sect in ["__entitlements", "__ents_der"] {
            let l_has = ls.has_section("__TEXT", sect);
            let r_has = rs.has_section("__TEXT", sect);
            if l_has != r_has {
                mismatches.push(ArchiveDiffMismatch {
                    category: "macho_load_commands".to_string(),
                    path: rel.to_string(),
                    detail: format!(
                        "{arch}: __TEXT,{sect} section presence differs: lhs={l_has} vs rhs={r_has}"
                    ),
                });
            }
        }
    }
}

fn compare_macho_metadata(
    rel: &str,
    le: &TreeEntryInfo,
    re: &TreeEntryInfo,
    ctx: &mut DiffContext<'_>,
) {
    match (
        macho_file_archs(&le.abs_path),
        macho_file_archs(&re.abs_path),
    ) {
        (Ok(l_archs), Ok(r_archs)) => {
            if l_archs != r_archs {
                ctx.mismatches.push(ArchiveDiffMismatch {
                    category: "macho_arch".to_string(),
                    path: rel.to_string(),
                    detail: format!(
                        "Mach-O architectures differ: lhs={l_archs:?} vs rhs={r_archs:?}"
                    ),
                });
            }
        }
        (Err(e), Ok(_)) => ctx.mismatches.push(ArchiveDiffMismatch {
            category: "macho_arch".to_string(),
            path: rel.to_string(),
            detail: format!("failed parsing lhs Mach-O architectures: {e:#}"),
        }),
        (Ok(_), Err(e)) => ctx.mismatches.push(ArchiveDiffMismatch {
            category: "macho_arch".to_string(),
            path: rel.to_string(),
            detail: format!("failed parsing rhs Mach-O architectures: {e:#}"),
        }),
        (Err(le_err), Err(re_err)) => ctx.mismatches.push(ArchiveDiffMismatch {
            category: "macho_arch".to_string(),
            path: rel.to_string(),
            detail: format!(
                "both lhs and rhs failed Mach-O architecture parsing: lhs={le_err:#}; rhs={re_err:#}"
            ),
        }),
    }

    match (
        macho_file_build_versions(&le.abs_path),
        macho_file_build_versions(&re.abs_path),
    ) {
        (Ok(l_bvs), Ok(r_bvs)) => {
            if l_bvs != r_bvs {
                ctx.mismatches.push(ArchiveDiffMismatch {
                    category: "macho_build_version".to_string(),
                    path: rel.to_string(),
                    detail: format!(
                        "Mach-O LC_BUILD_VERSION differs: lhs={l_bvs:?} vs rhs={r_bvs:?}"
                    ),
                });
            }
        }
        (Err(e), Ok(_)) => ctx.mismatches.push(ArchiveDiffMismatch {
            category: "macho_build_version".to_string(),
            path: rel.to_string(),
            detail: format!("failed parsing lhs Mach-O LC_BUILD_VERSION: {e:#}"),
        }),
        (Ok(_), Err(e)) => ctx.mismatches.push(ArchiveDiffMismatch {
            category: "macho_build_version".to_string(),
            path: rel.to_string(),
            detail: format!("failed parsing rhs Mach-O LC_BUILD_VERSION: {e:#}"),
        }),
        (Err(le_err), Err(re_err)) => ctx.mismatches.push(ArchiveDiffMismatch {
            category: "macho_build_version".to_string(),
            path: rel.to_string(),
            detail: format!(
                "both lhs and rhs failed Mach-O LC_BUILD_VERSION parsing: lhs={le_err:#}; rhs={re_err:#}"
            ),
        }),
    }

    match (
        parse_macho_structural_summary(&le.abs_path),
        parse_macho_structural_summary(&re.abs_path),
    ) {
        (Ok(l_struct), Ok(r_struct)) => compare_macho_structural_summaries(
            rel,
            &l_struct,
            &r_struct,
            ctx.mismatches,
            ctx.normalized,
        ),
        (Err(e), Ok(_)) => ctx.mismatches.push(ArchiveDiffMismatch {
            category: "macho_load_commands".to_string(),
            path: rel.to_string(),
            detail: format!("failed parsing lhs Mach-O load commands: {e:#}"),
        }),
        (Ok(_), Err(e)) => ctx.mismatches.push(ArchiveDiffMismatch {
            category: "macho_load_commands".to_string(),
            path: rel.to_string(),
            detail: format!("failed parsing rhs Mach-O load commands: {e:#}"),
        }),
        (Err(le_err), Err(re_err)) => ctx.mismatches.push(ArchiveDiffMismatch {
            category: "macho_load_commands".to_string(),
            path: rel.to_string(),
            detail: format!(
                "both lhs and rhs failed Mach-O load-command parsing: lhs={le_err:#}; rhs={re_err:#}"
            ),
        }),
    }

    match (
        extract_macho_entitlements_section(&le.abs_path),
        extract_macho_entitlements_section(&re.abs_path),
    ) {
        (Ok(None), Ok(None)) => {}
        (Ok(Some(l_ent)), Ok(Some(r_ent))) => {
            diff_plists_with_normalization(
                (rel, "entitlements_section"),
                l_ent,
                r_ent,
                ctx.ignore_set,
                &|_| "ignored_plist_key",
                ctx.mismatches,
                ctx.normalized,
            );
        }
        (Ok(Some(_)), Ok(None)) => ctx.mismatches.push(ArchiveDiffMismatch {
            category: "entitlements_section".to_string(),
            path: rel.to_string(),
            detail:
                "lhs carries embedded entitlements (__TEXT,__entitlements / __TEXT,__ents_der) but rhs does not"
                    .to_string(),
        }),
        (Ok(None), Ok(Some(_))) => ctx.mismatches.push(ArchiveDiffMismatch {
            category: "entitlements_section".to_string(),
            path: rel.to_string(),
            detail:
                "rhs carries embedded entitlements (__TEXT,__entitlements / __TEXT,__ents_der) but lhs does not"
                    .to_string(),
        }),
        (Err(e), Ok(_)) => ctx.mismatches.push(ArchiveDiffMismatch {
            category: "entitlements_section".to_string(),
            path: rel.to_string(),
            detail: format!("failed parsing lhs embedded entitlements section: {e:#}"),
        }),
        (Ok(_), Err(e)) => ctx.mismatches.push(ArchiveDiffMismatch {
            category: "entitlements_section".to_string(),
            path: rel.to_string(),
            detail: format!("failed parsing rhs embedded entitlements section: {e:#}"),
        }),
        (Err(le_err), Err(re_err)) => ctx.mismatches.push(ArchiveDiffMismatch {
            category: "entitlements_section".to_string(),
            path: rel.to_string(),
            detail: format!(
                "both lhs and rhs failed embedded entitlements section parsing: lhs={le_err:#}; rhs={re_err:#}"
            ),
        }),
    }
}

pub(super) fn compare_macho_files(
    rel: &str,
    le: &TreeEntryInfo,
    re: &TreeEntryInfo,
    ctx: &mut DiffContext<'_>,
) -> Result<()> {
    ctx.counters.machos_compared += 1;
    let l_raw = sha256_file(&le.abs_path)?;
    let r_raw = sha256_file(&re.abs_path)?;
    if l_raw == r_raw {
        return Ok(());
    }
    if !rel.contains(".dSYM/") {
        compare_macho_metadata(rel, le, re, ctx);
    }
    let (ld, rd) = match (
        macho_slice_digests(&le.abs_path),
        macho_slice_digests(&re.abs_path),
    ) {
        (Ok(l), Ok(r)) => (l, r),
        (l, r) => {
            let err = l
                .err()
                .or(r.err())
                .map(|e| format!("{e:#}"))
                .unwrap_or_default();
            ctx.mismatches.push(ArchiveDiffMismatch {
                category: "macho_content".to_string(),
                path: rel.to_string(),
                detail: format!(
                    "bytes differ and Mach-O could not be normalized ({err}): lhs sha256={} vs rhs sha256={}",
                    short_hex(&l_raw),
                    short_hex(&r_raw)
                ),
            });
            return Ok(());
        }
    };
    let l_by_arch: BTreeMap<&str, &MachoSliceDigest> =
        ld.iter().map(|d| (d.arch.as_str(), d)).collect();
    let r_by_arch: BTreeMap<&str, &MachoSliceDigest> =
        rd.iter().map(|d| (d.arch.as_str(), d)).collect();
    let differing: Vec<&str> = l_by_arch
        .iter()
        .filter(|(a, l)| {
            r_by_arch
                .get(*a)
                .map(|r| r.normalized != l.normalized)
                .unwrap_or(true)
        })
        .map(|(a, _)| *a)
        .chain(
            r_by_arch
                .keys()
                .filter(|a| !l_by_arch.contains_key(*a))
                .copied(),
        )
        .collect();
    if !differing.is_empty() {
        ctx.mismatches.push(ArchiveDiffMismatch {
            category: "macho_content".to_string(),
            path: rel.to_string(),
            detail: format!(
                "Mach-O content differs after removing code signature and LC_UUID in slice(s) {differing:?}"
            ),
        });
        return Ok(());
    }
    let mut explained = false;
    for (arch, l) in &l_by_arch {
        let r = r_by_arch[arch];
        if l.uuid != r.uuid {
            explained = true;
            ctx.normalized.push(NormalizedDifference {
                kind: "macho_lc_uuid".into(),
                path: rel.to_string(),
                detail: format!(
                    "{arch}: lhs={} vs rhs={}",
                    l.uuid.map(hex::encode).unwrap_or_else(|| "none".into()),
                    r.uuid.map(hex::encode).unwrap_or_else(|| "none".into())
                ),
            });
        }
        if l.signature != r.signature {
            explained = true;
            ctx.normalized.push(NormalizedDifference {
                kind: "macho_code_signature".into(),
                path: rel.to_string(),
                detail: format!("{arch}: code signature blob differs"),
            });
        }
    }
    if !explained {
        ctx.normalized.push(NormalizedDifference {
            kind: "macho_layout".into(),
            path: rel.to_string(),
            detail: "slices identical; universal header layout or signature padding differs".into(),
        });
    }
    Ok(())
}
