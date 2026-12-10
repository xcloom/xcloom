use crate::archive::{bundle_executable, discover_executable_bundles, read_archived_entitlements};
use anyhow::{bail, Context, Result};
use plist::{Dictionary, Value as PlistValue};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
use xcloom_core::macho::{
    extract_macho_entitlements_section, is_macho_or_fat_file, macho_file_archs,
    macho_file_build_versions, parse_macho_structural_summary, parse_macho_uuids,
    MachoOrderedDylibLoad, MachoSliceStructure, MachoUuid, MH_BUNDLE, MH_DYLIB,
};
use xcloom_core::plist_ext::{extract_cms_plist, read_plist_preserving_format};
use xcloom_core::zip_read::ZipArchiveReader;

/// Entry-count cap for confined `.ipa` unpacking. Every ZIP central-directory record takes at
/// least 46 bytes, so this bound costs no more memory than the archive's own directory; large
/// real-world games and media apps ship well over 100k files.
pub const DEFAULT_MAX_IPA_ENTRIES: usize = 1_048_576;
pub const MAX_IPA_TOTAL_UNPACK_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB safety bound
pub const MAX_IPA_SINGLE_ENTRY_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB per member
/// `verify diff-ipa` bounds: the oracle must open the biggest real App Store packages
/// (4 GiB uncompressed app limit, larger with on-demand resources), so its caps are wider.
pub const DIFF_MAX_IPA_TOTAL_UNPACK_BYTES: u64 = 32 * 1024 * 1024 * 1024;
pub const DIFF_MAX_IPA_SINGLE_ENTRY_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// AppleDouble header magic (`._name` resource-fork sidecars written by macOS on non-HFS media).
pub(crate) const APPLE_DOUBLE_MAGIC: [u8; 4] = [0x00, 0x05, 0x16, 0x07];

/// Mismatch categories that concern file *content* rather than bundle *structure*.
const CONTENT_CATEGORIES: &[&str] = &["content", "macho_content", "plist_resource", "assets_car"];

/// Everything the oracle deliberately does not compare byte-for-byte, with the reason. Printed
/// in every report so "equivalent" always says exactly what it ignored.
pub const NORMALIZATION_RULES: &[(&str, &str)] = &[
    (
        "macho_code_signature",
        "Mach-O LC_CODE_SIGNATURE blob, its dataoff/datasize, __LINKEDIT filesize/vmsize and trailing zero padding are excluded from the Mach-O content hash",
    ),
    (
        "macho_lc_uuid",
        "Mach-O LC_UUID bytes are zeroed before hashing (executables, frameworks and dSYM DWARF files)",
    ),
    (
        "macho_layout",
        "Universal (fat) header slice offsets/alignment are ignored; each architecture slice is hashed on its own",
    ),
    (
        "code_signature_resources",
        "files under _CodeSignature/ (CodeResources, detached signatures) are not content-compared; every file they seal is compared directly",
    ),
    (
        "plist_serialization",
        "Info.plist files, and .strings / .stringsdict / .plist resources stored as binary or XML plists, are compared as parsed values: XML vs binary encoding and key order are ignored (text-format .strings files are compared as bytes)",
    ),
    (
        "ignored_plist_key",
        "Info.plist / provisioning-profile keys passed with --ignore-plist-key",
    ),
    (
        "archive_creation_date",
        "CreationDate in the .xcarchive root Info.plist",
    ),
    (
        "provisioning_profile_envelope",
        "embedded provisioning profiles are compared by their decoded plist payload; the CMS signature envelope is ignored",
    ),
    (
        "finder_metadata",
        ".DS_Store files and AppleDouble `._*` files (magic 0x00051607) are skipped",
    ),
    (
        "timestamps",
        "file modification times and ZIP entry timestamps are never compared",
    ),
    (
        "assets_car_rendition_equivalence",
        "Assets.car files whose raw BOM bytes differ (timestamps, block order, or compression) but whose renditions, metadata, and decoded pixels match",
    ),
    (
        "archive_timestamp_nondeterminism",
        "archive or dSYM relocation timestamp files proven nondeterministic by a two-run consecutive native xcodebuild self-diff baseline",
    ),
    (
        "xcodebuild_self_diff_nondeterminism",
        "content or plist differences bounded strictly by a two-run consecutive native xcodebuild self-diff baseline",
    ),
    (
        "xcode_build_dir_rpath",
        "host-specific absolute Xcode Debug/Release PackageFrameworks build-directory LC_RPATH entries excluded from runtime rpath comparison",
    ),
    (
        "macho_dylib_load_order",
        "identical Mach-O dylib load sets whose two-level namespace load-command ordering differs",
    ),
];

/// How each kind of file is compared, printed in every report.
pub const COMPARISON_METHODS: &[(&str, &str)] = &[
    ("Info.plist", "parsed plist dictionary"),
    (
        "*.strings, *.stringsdict, other *.plist",
        "parsed plist value when both files are binary or XML plists, else bytes",
    ),
    (
        "embedded.mobileprovision / embedded.provisionprofile",
        "decoded plist payload",
    ),
    (
        "Mach-O",
        "architectures, LC_BUILD_VERSION, load commands (filetype, MH_APP_EXTENSION_SAFE, LC_ID_DYLIB, LC_RPATH, dylib loads, LC_MAIN, __TEXT,__entitlements), embedded entitlements section payload, and a per-slice hash without signature and LC_UUID",
    ),
    (
        "Assets.car",
        "SHA-256 of bytes, falling back to rendition metadata and decoded key-pixel equivalence when both files are valid BOMStore catalogs",
    ),
    ("_CodeSignature/*", "not content-compared"),
    ("every other file", "SHA-256 of the bytes"),
];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ArchiveDiffOptions {
    pub ignore_plist_keys: Vec<String>,
    pub verify_codesign: bool,
    /// Optional nondeterminism baseline computed by diffing two consecutive identical native
    /// `xcodebuild` runs. Never normalizes structural, permission, symlink, arch, dSYM UUID, or
    /// signing mismatches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_diff_baseline: Option<crate::archive_parity::ArchiveSelfDiffBaseline>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveDiffMismatch {
    pub category: String,
    pub path: String,
    pub detail: String,
}

/// A difference that exists between the two inputs but was normalized away by one of the
/// [`NORMALIZATION_RULES`] (`kind` is the rule id).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedDifference {
    pub kind: String,
    pub path: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveDiffReport {
    /// Same as `content_equivalent`: the strict verdict.
    pub equivalent: bool,
    /// File tree, entry kinds, `+x` bits, symlink targets, Info.plist dictionaries, Mach-O
    /// architectures / `LC_BUILD_VERSION`, provisioning payloads, dSYM pairing, entitlements.
    #[serde(default)]
    pub structurally_equivalent: bool,
    /// Structural equivalence plus byte content: SHA-256 of every regular file, normalized
    /// content hash of every Mach-O slice.
    #[serde(default)]
    pub content_equivalent: bool,
    pub mismatches: Vec<ArchiveDiffMismatch>,
    /// Differences that were present but ignored under a normalization rule.
    #[serde(default)]
    pub normalized: Vec<NormalizedDifference>,
    pub summary: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TreeNodeKind {
    Directory,
    RegularFile { size: u64, executable: bool },
    Symlink { target: String },
}

#[derive(Debug, Clone)]
struct TreeEntryInfo {
    abs_path: PathBuf,
    kind: TreeNodeKind,
}

fn starts_with_apple_double_magic(path: &Path) -> bool {
    let mut magic = [0u8; 4];
    fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut magic))
        .map(|_| magic == APPLE_DOUBLE_MAGIC)
        .unwrap_or(false)
}

fn collect_tree_entries(
    root: &Path,
    cur: &Path,
    out: &mut BTreeMap<String, TreeEntryInfo>,
    skipped: &mut Vec<String>,
) -> Result<()> {
    let mut dir_items: Vec<PathBuf> = fs::read_dir(cur)
        .with_context(|| format!("reading directory {}", cur.display()))?
        .filter_map(|e| e.ok().map(|x| x.path()))
        .collect();
    dir_items.sort();

    for p in dir_items {
        let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let sm = fs::symlink_metadata(&p).with_context(|| format!("stat {}", p.display()))?;
        let rel = p
            .strip_prefix(root)?
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");
        let ft = sm.file_type();
        // Only real Finder metadata (`.DS_Store`, AppleDouble `._*`) and XCLoom's own archive
        // ownership sentinel (`.xcloom-archive` at the archive root) are skipped.
        if ft.is_file()
            && (fname == ".DS_Store"
                || rel == crate::archive::XCLOOM_ARCHIVE_SENTINEL
                || (fname.starts_with("._") && starts_with_apple_double_magic(&p)))
        {
            skipped.push(rel);
            continue;
        }
        if ft.is_symlink() {
            let target = fs::read_link(&p)
                .map(|t| t.to_string_lossy().into_owned())
                .unwrap_or_default();
            out.insert(
                rel,
                TreeEntryInfo {
                    abs_path: p,
                    kind: TreeNodeKind::Symlink { target },
                },
            );
        } else if ft.is_dir() {
            out.insert(
                rel,
                TreeEntryInfo {
                    abs_path: p.clone(),
                    kind: TreeNodeKind::Directory,
                },
            );
            collect_tree_entries(root, &p, out, skipped)?;
        } else if ft.is_file() {
            #[cfg(unix)]
            let executable = {
                use std::os::unix::fs::PermissionsExt;
                (sm.permissions().mode() & 0o111) != 0
            };
            #[cfg(not(unix))]
            let executable = false;
            out.insert(
                rel,
                TreeEntryInfo {
                    abs_path: p,
                    kind: TreeNodeKind::RegularFile {
                        size: sm.len(),
                        executable,
                    },
                },
            );
        }
    }
    Ok(())
}

fn is_info_plist_rel_path(rel: &str) -> bool {
    rel == "Info.plist" || rel.ends_with("/Info.plist")
}

/// Resources Xcode usually stores as plists (`.strings` and `.stringsdict` are binary plists in
/// built products; text-format `.strings` files fail to parse and are compared as bytes).
fn is_plist_resource_rel_path(rel: &str) -> bool {
    !is_info_plist_rel_path(rel)
        && [".strings", ".stringsdict", ".plist"]
            .iter()
            .any(|ext| rel.ends_with(ext))
}

/// Parse a binary or XML plist of any root type; `None` when the file is not one.
fn read_plist_value(path: &Path) -> Option<PlistValue> {
    let raw = fs::read(path).ok()?;
    PlistValue::from_reader(std::io::Cursor::new(raw)).ok()
}

fn is_provisioning_profile_rel_path(rel: &str) -> bool {
    rel.ends_with("/embedded.mobileprovision")
        || rel.ends_with("/embedded.provisionprofile")
        || rel == "embedded.mobileprovision"
        || rel == "embedded.provisionprofile"
}

fn is_inside_dsym_bundle(rel: &str) -> bool {
    rel.contains(".dSYM/")
}

fn is_code_signature_rel_path(rel: &str) -> bool {
    rel.split('/').any(|c| c == "_CodeSignature")
}

/// Streaming SHA-256 of a whole file.
fn sha256_file(path: &Path) -> Result<[u8; 32]> {
    let mut f = fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().into())
}

fn short_hex(d: &[u8]) -> String {
    hex::encode(&d[..d.len().min(8)])
}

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
        0xcafebabe | 0xcafebabf => {
            let is64 = magic_be == 0xcafebabf;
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
                if off.checked_add(size).map(|e| e > file_len).unwrap_or(true) {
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

/// Per-slice normalized digests of a Mach-O (thin or universal) file.
fn macho_slice_digests(path: &Path) -> Result<Vec<MachoSliceDigest>> {
    let mut f = fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let file_len = f.metadata()?.len();
    let mut out = Vec::new();
    for (soff, slen) in slice_ranges(&mut f, file_len)? {
        let mut mh = [0u8; 32];
        f.seek(SeekFrom::Start(soff))?;
        f.read_exact(&mut mh[..28])?;
        let magic = u32::from_le_bytes(mh[0..4].try_into().unwrap());
        let is64 = match magic {
            0xfeed_facf => true,
            0xfeed_face => false,
            _ => bail!(
                "unsupported Mach-O magic 0x{magic:08x} in {}",
                path.display()
            ),
        };
        let hdr_len = if is64 { 32u64 } else { 28 };
        let cputype = u32::from_le_bytes(mh[4..8].try_into().unwrap());
        let cpusub = u32::from_le_bytes(mh[8..12].try_into().unwrap()) & 0x00ff_ffff;
        let ncmds = u32::from_le_bytes(mh[16..20].try_into().unwrap()) as usize;
        let sizeofcmds = u32::from_le_bytes(mh[20..24].try_into().unwrap()) as u64;
        if hdr_len + sizeofcmds > slen {
            bail!("load commands exceed slice in {}", path.display());
        }
        let mut cmds = vec![0u8; sizeofcmds as usize];
        f.seek(SeekFrom::Start(soff + hdr_len))?;
        f.read_exact(&mut cmds)?;

        let mut zero: Vec<(u64, u64)> = Vec::new();
        let mut uuid = None;
        let mut sig_range: Option<(u64, u64)> = None;
        let mut off = 0usize;
        for _ in 0..ncmds {
            if off + 8 > cmds.len() {
                break;
            }
            let cmd = u32::from_le_bytes(cmds[off..off + 4].try_into().unwrap());
            let cmdsize = u32::from_le_bytes(cmds[off + 4..off + 8].try_into().unwrap()) as usize;
            if cmdsize < 8 || off + cmdsize > cmds.len() {
                break;
            }
            let abs = soff + hdr_len + off as u64;
            match cmd {
                // LC_UUID
                0x1b if cmdsize >= 24 => {
                    uuid = Some(cmds[off + 8..off + 24].try_into().unwrap());
                    zero.push((abs + 8, abs + 24));
                }
                // LC_CODE_SIGNATURE
                0x1d if cmdsize >= 16 => {
                    let dataoff =
                        u32::from_le_bytes(cmds[off + 8..off + 12].try_into().unwrap()) as u64;
                    let datasize =
                        u32::from_le_bytes(cmds[off + 12..off + 16].try_into().unwrap()) as u64;
                    zero.push((abs + 8, abs + 16));
                    if dataoff.saturating_add(datasize) <= slen {
                        sig_range = Some((dataoff, datasize));
                    }
                }
                // LC_SEGMENT_64 __LINKEDIT: vmsize / filesize grow with the signature
                0x19 if cmdsize >= 72 && &cmds[off + 8..off + 18] == b"__LINKEDIT" => {
                    zero.push((abs + 32, abs + 40));
                    zero.push((abs + 48, abs + 56));
                }
                // LC_SEGMENT __LINKEDIT (32-bit, e.g. arm64_32 watchOS)
                0x01 if cmdsize >= 56 && &cmds[off + 8..off + 18] == b"__LINKEDIT" => {
                    zero.push((abs + 28, abs + 32));
                    zero.push((abs + 36, abs + 40));
                }
                _ => {}
            }
            off += cmdsize;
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
        let arch = match (cputype, cpusub) {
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

fn filter_plist_value(
    val: &PlistValue,
    key_prefix: &str,
    ignore_set: &BTreeSet<&str>,
) -> PlistValue {
    match val {
        PlistValue::Dictionary(dict) => {
            let mut cleaned = Dictionary::new();
            for (k, v) in dict {
                let dotted = if key_prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{key_prefix}.{k}")
                };
                if ignore_set.contains(k.as_str()) || ignore_set.contains(dotted.as_str()) {
                    continue;
                }
                cleaned.insert(k.clone(), filter_plist_value(v, &dotted, ignore_set));
            }
            PlistValue::Dictionary(cleaned)
        }
        PlistValue::Array(arr) => PlistValue::Array(
            arr.iter()
                .map(|item| filter_plist_value(item, key_prefix, ignore_set))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn diff_plist_dictionaries(
    rel_path: &str,
    category: &str,
    key_prefix: &str,
    lhs: &Dictionary,
    rhs: &Dictionary,
    mismatches: &mut Vec<ArchiveDiffMismatch>,
) {
    let all_keys: BTreeSet<&str> = lhs.keys().chain(rhs.keys()).map(String::as_str).collect();
    for k in all_keys {
        let full_key = if key_prefix.is_empty() {
            k.to_string()
        } else {
            format!("{key_prefix}.{k}")
        };
        match (lhs.get(k), rhs.get(k)) {
            (Some(_), None) => mismatches.push(ArchiveDiffMismatch {
                category: category.to_string(),
                path: rel_path.to_string(),
                detail: format!("plist key '{full_key}' present only in lhs"),
            }),
            (None, Some(_)) => mismatches.push(ArchiveDiffMismatch {
                category: category.to_string(),
                path: rel_path.to_string(),
                detail: format!("plist key '{full_key}' present only in rhs"),
            }),
            (Some(PlistValue::Dictionary(ld)), Some(PlistValue::Dictionary(rd))) => {
                diff_plist_dictionaries(rel_path, category, &full_key, ld, rd, mismatches);
            }
            (Some(lv), Some(rv)) if lv != rv => mismatches.push(ArchiveDiffMismatch {
                category: category.to_string(),
                path: rel_path.to_string(),
                detail: format!("plist key '{full_key}' differs: lhs={lv:?} vs rhs={rv:?}"),
            }),
            _ => {}
        }
    }
}

/// Diff two plist dictionaries with and without the ignore set: differences that only appear
/// unfiltered are reported as normalized (`kind_for(detail)`), the rest as mismatches.
#[allow(clippy::too_many_arguments)]
fn diff_plists_with_normalization(
    rel: &str,
    category: &str,
    key_prefix: &str,
    lhs: Dictionary,
    rhs: Dictionary,
    ignore_set: &BTreeSet<&str>,
    kind_for: &dyn Fn(&str) -> &'static str,
    mismatches: &mut Vec<ArchiveDiffMismatch>,
    normalized: &mut Vec<NormalizedDifference>,
) -> bool {
    let mut raw = Vec::new();
    diff_plist_dictionaries(rel, category, key_prefix, &lhs, &rhs, &mut raw);
    let lf = filter_plist_value(&PlistValue::Dictionary(lhs), key_prefix, ignore_set)
        .into_dictionary()
        .unwrap_or_default();
    let rf = filter_plist_value(&PlistValue::Dictionary(rhs), key_prefix, ignore_set)
        .into_dictionary()
        .unwrap_or_default();
    let mut kept = Vec::new();
    diff_plist_dictionaries(rel, category, key_prefix, &lf, &rf, &mut kept);
    for m in &raw {
        if !kept.contains(m) {
            normalized.push(NormalizedDifference {
                kind: kind_for(&m.detail).to_string(),
                path: rel.to_string(),
                detail: m.detail.clone(),
            });
        }
    }
    let equal = kept.is_empty();
    mismatches.extend(kept);
    equal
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

fn verify_archive_dsym_uuid_parity(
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

#[cfg(target_os = "macos")]
fn verify_and_extract_bundle_codesign(
    bundle_path: &Path,
) -> std::result::Result<Dictionary, String> {
    use std::io::Cursor;
    use std::process::Command;

    if !Path::new("/usr/bin/codesign").is_file() {
        xcloom_sign::verify_signature_pure(bundle_path).map_err(|e| format!("{e:#}"))?;
        return Ok(read_archived_entitlements(bundle_path));
    }

    let v_out = Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict"])
        .arg(bundle_path)
        .output()
        .map_err(|e| format!("failed to spawn /usr/bin/codesign: {e}"))?;
    if !v_out.status.success() {
        return Err(String::from_utf8_lossy(&v_out.stderr).trim().to_string());
    }

    let e_out = Command::new("/usr/bin/codesign")
        .args(["-d", "--entitlements", ":-"])
        .arg(bundle_path)
        .output()
        .map_err(|e| format!("failed to extract entitlements via codesign: {e}"))?;
    if !e_out.status.success() {
        return Err(String::from_utf8_lossy(&e_out.stderr).trim().to_string());
    }
    if let Some(xml_idx) = e_out.stdout.windows(5).position(|w| w == b"<?xml")
        && let Ok(PlistValue::Dictionary(dict)) =
            PlistValue::from_reader_xml(Cursor::new(&e_out.stdout[xml_idx..]))
    {
        return Ok(dict);
    }
    Ok(Dictionary::new())
}

#[cfg(not(target_os = "macos"))]
fn verify_and_extract_bundle_codesign(
    bundle_path: &Path,
) -> std::result::Result<Dictionary, String> {
    xcloom_sign::verify_signature_pure(bundle_path).map_err(|e| format!("{e:#}"))?;
    Ok(read_archived_entitlements(bundle_path))
}

fn is_signable_bundle_dir(p: &Path) -> bool {
    let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
    matches!(
        ext,
        "app" | "appex" | "xpc" | "framework" | "systemextension"
    ) && (p.join("Info.plist").is_file()
        || p.join("Contents/Info.plist").is_file()
        || p.join("Resources/Info.plist").is_file())
}

fn discover_all_apps_and_extensions_under(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    if root.is_dir() && is_signable_bundle_dir(root) {
        found.push(root.to_path_buf());
    }
    fn walk(cur: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = fs::read_dir(cur) else {
            return;
        };
        let mut sorted: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        sorted.sort();
        for p in sorted {
            let Ok(sm) = fs::symlink_metadata(&p) else {
                continue;
            };
            if sm.file_type().is_symlink() || !sm.is_dir() {
                continue;
            }
            let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if fname == "_CodeSignature" || fname == "SC_Info" || fname.ends_with(".dSYM") {
                continue;
            }
            if is_signable_bundle_dir(&p) {
                out.push(p.clone());
            }
            walk(&p, out);
        }
    }
    walk(root, &mut found);
    found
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

struct CompareCounters {
    plists_compared: usize,
    plist_resources_compared: usize,
    plist_resources_parsed: usize,
    machos_compared: usize,
    profiles_compared: usize,
    files_hashed: usize,
}

#[allow(clippy::too_many_arguments)]
fn compare_regular_files(
    rel: &str,
    le: &TreeEntryInfo,
    re: &TreeEntryInfo,
    is_xcarchive: bool,
    ignore_set: &BTreeSet<&str>,
    counters: &mut CompareCounters,
    mismatches: &mut Vec<ArchiveDiffMismatch>,
    normalized: &mut Vec<NormalizedDifference>,
) -> Result<()> {
    let (lsz, rsz) = match (&le.kind, &re.kind) {
        (TreeNodeKind::RegularFile { size: l, .. }, TreeNodeKind::RegularFile { size: r, .. }) => {
            (*l, *r)
        }
        _ => return Ok(()),
    };

    // 1. Info.plist: semantic dictionary comparison; serialization differences are normalized.
    if is_info_plist_rel_path(rel) {
        counters.plists_compared += 1;
        match (
            read_plist_preserving_format(&le.abs_path),
            read_plist_preserving_format(&re.abs_path),
        ) {
            (Ok((ld, _)), Ok((rd, _))) => {
                let archive_root_plist = is_xcarchive && rel == "Info.plist";
                let mut set = ignore_set.clone();
                if archive_root_plist {
                    set.insert("CreationDate");
                }
                let kind_for = |detail: &str| -> &'static str {
                    if archive_root_plist && detail.contains("'CreationDate'") {
                        "archive_creation_date"
                    } else {
                        "ignored_plist_key"
                    }
                };
                let equal = diff_plists_with_normalization(
                    rel,
                    "info_plist",
                    "",
                    ld,
                    rd,
                    &set,
                    &kind_for,
                    mismatches,
                    normalized,
                );
                if equal && sha256_file(&le.abs_path)? != sha256_file(&re.abs_path)? {
                    normalized.push(NormalizedDifference {
                        kind: "plist_serialization".into(),
                        path: rel.to_string(),
                        detail: format!(
                            "same dictionary, different bytes (lhs={lsz}B vs rhs={rsz}B)"
                        ),
                    });
                }
            }
            (Err(e), _) => mismatches.push(ArchiveDiffMismatch {
                category: "info_plist".to_string(),
                path: rel.to_string(),
                detail: format!("failed parsing lhs Info.plist: {e}"),
            }),
            (_, Err(e)) => mismatches.push(ArchiveDiffMismatch {
                category: "info_plist".to_string(),
                path: rel.to_string(),
                detail: format!("failed parsing rhs Info.plist: {e}"),
            }),
        }
        return Ok(());
    }

    // 2. Provisioning profiles: the whole decoded payload is compared; the CMS envelope is not.
    if is_provisioning_profile_rel_path(rel) {
        counters.profiles_compared += 1;
        let l_raw = fs::read(&le.abs_path).unwrap_or_default();
        let r_raw = fs::read(&re.abs_path).unwrap_or_default();
        if l_raw == r_raw {
            return Ok(());
        }
        match (extract_cms_plist(&l_raw), extract_cms_plist(&r_raw)) {
            (Ok(lp), Ok(rp)) => {
                let equal = diff_plists_with_normalization(
                    rel,
                    "provisioning_profile",
                    "",
                    lp,
                    rp,
                    ignore_set,
                    &|_| "ignored_plist_key",
                    mismatches,
                    normalized,
                );
                if equal {
                    normalized.push(NormalizedDifference {
                        kind: "provisioning_profile_envelope".into(),
                        path: rel.to_string(),
                        detail: "same decoded profile payload, different CMS envelope bytes".into(),
                    });
                }
            }
            (Err(e), _) => mismatches.push(ArchiveDiffMismatch {
                category: "provisioning_profile".to_string(),
                path: rel.to_string(),
                detail: format!("invalid lhs provisioning profile: {e}"),
            }),
            (_, Err(e)) => mismatches.push(ArchiveDiffMismatch {
                category: "provisioning_profile".to_string(),
                path: rel.to_string(),
                detail: format!("invalid rhs provisioning profile: {e}"),
            }),
        }
        return Ok(());
    }

    // 3. `_CodeSignature/*`: seals of the other files, which are compared directly.
    if is_code_signature_rel_path(rel) {
        if sha256_file(&le.abs_path)? != sha256_file(&re.abs_path)? {
            normalized.push(NormalizedDifference {
                kind: "code_signature_resources".into(),
                path: rel.to_string(),
                detail: format!("signature resource bytes differ (lhs={lsz}B vs rhs={rsz}B)"),
            });
        }
        return Ok(());
    }

    // 4. Mach-O: structural slice checks plus a normalized content hash per architecture.
    let l_macho = is_macho_or_fat_file(&le.abs_path);
    let r_macho = is_macho_or_fat_file(&re.abs_path);
    if l_macho && r_macho {
        counters.machos_compared += 1;
        let l_raw = sha256_file(&le.abs_path)?;
        let r_raw = sha256_file(&re.abs_path)?;
        if l_raw == r_raw {
            return Ok(());
        }
        if !is_inside_dsym_bundle(rel) {
            match (
                macho_file_archs(&le.abs_path),
                macho_file_archs(&re.abs_path),
            ) {
                (Ok(l_archs), Ok(r_archs)) => {
                    if l_archs != r_archs {
                        mismatches.push(ArchiveDiffMismatch {
                            category: "macho_arch".to_string(),
                            path: rel.to_string(),
                            detail: format!(
                                "Mach-O architectures differ: lhs={l_archs:?} vs rhs={r_archs:?}"
                            ),
                        });
                    }
                }
                (Err(e), Ok(_)) => mismatches.push(ArchiveDiffMismatch {
                    category: "macho_arch".to_string(),
                    path: rel.to_string(),
                    detail: format!("failed parsing lhs Mach-O architectures: {e:#}"),
                }),
                (Ok(_), Err(e)) => mismatches.push(ArchiveDiffMismatch {
                    category: "macho_arch".to_string(),
                    path: rel.to_string(),
                    detail: format!("failed parsing rhs Mach-O architectures: {e:#}"),
                }),
                (Err(le_err), Err(re_err)) => mismatches.push(ArchiveDiffMismatch {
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
                        mismatches.push(ArchiveDiffMismatch {
                            category: "macho_build_version".to_string(),
                            path: rel.to_string(),
                            detail: format!(
                                "Mach-O LC_BUILD_VERSION differs: lhs={l_bvs:?} vs rhs={r_bvs:?}"
                            ),
                        });
                    }
                }
                (Err(e), Ok(_)) => mismatches.push(ArchiveDiffMismatch {
                    category: "macho_build_version".to_string(),
                    path: rel.to_string(),
                    detail: format!("failed parsing lhs Mach-O LC_BUILD_VERSION: {e:#}"),
                }),
                (Ok(_), Err(e)) => mismatches.push(ArchiveDiffMismatch {
                    category: "macho_build_version".to_string(),
                    path: rel.to_string(),
                    detail: format!("failed parsing rhs Mach-O LC_BUILD_VERSION: {e:#}"),
                }),
                (Err(le_err), Err(re_err)) => mismatches.push(ArchiveDiffMismatch {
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
                    mismatches,
                    normalized,
                ),
                (Err(e), Ok(_)) => mismatches.push(ArchiveDiffMismatch {
                    category: "macho_load_commands".to_string(),
                    path: rel.to_string(),
                    detail: format!("failed parsing lhs Mach-O load commands: {e:#}"),
                }),
                (Ok(_), Err(e)) => mismatches.push(ArchiveDiffMismatch {
                    category: "macho_load_commands".to_string(),
                    path: rel.to_string(),
                    detail: format!("failed parsing rhs Mach-O load commands: {e:#}"),
                }),
                (Err(le_err), Err(re_err)) => mismatches.push(ArchiveDiffMismatch {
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
                        rel,
                        "entitlements_section",
                        "",
                        l_ent,
                        r_ent,
                        ignore_set,
                        &|_| "ignored_plist_key",
                        mismatches,
                        normalized,
                    );
                }
                (Ok(Some(_)), Ok(None)) => mismatches.push(ArchiveDiffMismatch {
                    category: "entitlements_section".to_string(),
                    path: rel.to_string(),
                    detail:
                        "lhs carries embedded entitlements (__TEXT,__entitlements / __TEXT,__ents_der) but rhs does not"
                            .to_string(),
                }),
                (Ok(None), Ok(Some(_))) => mismatches.push(ArchiveDiffMismatch {
                    category: "entitlements_section".to_string(),
                    path: rel.to_string(),
                    detail:
                        "rhs carries embedded entitlements (__TEXT,__entitlements / __TEXT,__ents_der) but lhs does not"
                            .to_string(),
                }),
                (Err(e), Ok(_)) => mismatches.push(ArchiveDiffMismatch {
                    category: "entitlements_section".to_string(),
                    path: rel.to_string(),
                    detail: format!("failed parsing lhs embedded entitlements section: {e:#}"),
                }),
                (Ok(_), Err(e)) => mismatches.push(ArchiveDiffMismatch {
                    category: "entitlements_section".to_string(),
                    path: rel.to_string(),
                    detail: format!("failed parsing rhs embedded entitlements section: {e:#}"),
                }),
                (Err(le_err), Err(re_err)) => mismatches.push(ArchiveDiffMismatch {
                    category: "entitlements_section".to_string(),
                    path: rel.to_string(),
                    detail: format!(
                        "both lhs and rhs failed embedded entitlements section parsing: lhs={le_err:#}; rhs={re_err:#}"
                    ),
                }),
            }
        }
        let (ld, rd) = match (
            macho_slice_digests(&le.abs_path),
            macho_slice_digests(&re.abs_path),
        ) {
            (Ok(l), Ok(r)) => (l, r),
            (l, r) => {
                // Unparseable load commands: fall back to strict byte comparison.
                let err = l
                    .err()
                    .or(r.err())
                    .map(|e| format!("{e:#}"))
                    .unwrap_or_default();
                mismatches.push(ArchiveDiffMismatch {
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
            mismatches.push(ArchiveDiffMismatch {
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
                normalized.push(NormalizedDifference {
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
                normalized.push(NormalizedDifference {
                    kind: "macho_code_signature".into(),
                    path: rel.to_string(),
                    detail: format!("{arch}: code signature blob differs"),
                });
            }
        }
        if !explained {
            normalized.push(NormalizedDifference {
                kind: "macho_layout".into(),
                path: rel.to_string(),
                detail: "slices identical; universal header layout or signature padding differs"
                    .into(),
            });
        }
        return Ok(());
    }

    // 5. Plist-encoded resources (`.strings`, `.stringsdict`, other `.plist`): parsed values when
    //    both files are binary or XML plists; text `.strings` files fall through to bytes.
    let differ = lsz != rsz || sha256_file(&le.abs_path)? != sha256_file(&re.abs_path)?;
    let mut text_note = "";
    if is_plist_resource_rel_path(rel) {
        counters.plist_resources_compared += 1;
        if !differ {
            return Ok(());
        }
        match (
            read_plist_value(&le.abs_path),
            read_plist_value(&re.abs_path),
        ) {
            (Some(lv), Some(rv)) => {
                counters.plist_resources_parsed += 1;
                let equal = match (lv, rv) {
                    (PlistValue::Dictionary(ld), PlistValue::Dictionary(rd)) => {
                        diff_plists_with_normalization(
                            rel,
                            "plist_resource",
                            "",
                            ld,
                            rd,
                            &BTreeSet::new(),
                            &|_| "plist_serialization",
                            mismatches,
                            normalized,
                        )
                    }
                    (lv, rv) if lv == rv => true,
                    _ => {
                        mismatches.push(ArchiveDiffMismatch {
                            category: "plist_resource".to_string(),
                            path: rel.to_string(),
                            detail: "parsed plist values differ (root is not a dictionary)".into(),
                        });
                        false
                    }
                };
                if equal {
                    normalized.push(NormalizedDifference {
                        kind: "plist_serialization".into(),
                        path: rel.to_string(),
                        detail: format!(
                            "compared as parsed plist values: equal; bytes differ (lhs={lsz}B vs rhs={rsz}B, key order or encoding)"
                        ),
                    });
                }
                return Ok(());
            }
            _ => text_note = " (not a binary or XML plist; compared as bytes)",
        }
    }

    // 5b. Real BOMStore `Assets.car` catalogs whose raw bytes differ: compare renditions and
    //     decoded pixels before failing. Synthetic/non-BOMStore files fall through to raw SHA-256.
    if (rel == "Assets.car" || rel.ends_with("/Assets.car")) && differ {
        let is_bom = |p: &Path| -> bool {
            xcloom_core::fs_safe::read_bounded_regular_prefix(p, 8)
                .is_ok_and(|b| b.as_slice() == b"BOMStore")
        };
        if is_bom(&le.abs_path) && is_bom(&re.abs_path) {
            match crate::archive_parity::compare_assets_car(&le.abs_path, &re.abs_path) {
                Ok(car_rep) if car_rep.equivalent => {
                    normalized.push(NormalizedDifference {
                        kind: "assets_car_rendition_equivalence".into(),
                        path: rel.to_string(),
                        detail: format!(
                            "{} rendition(s) and {} pixel rendition(s) matched (lhs={}B vs rhs={}B; assetutil_checked={})",
                            car_rep.renditions_compared,
                            car_rep.pixel_renditions_verified,
                            lsz,
                            rsz,
                            car_rep.assetutil_checked
                        ),
                    });
                    return Ok(());
                }
                Ok(car_rep) => {
                    for cm in car_rep.mismatches {
                        mismatches.push(ArchiveDiffMismatch {
                            category: "assets_car".to_string(),
                            path: rel.to_string(),
                            detail: cm,
                        });
                    }
                    return Ok(());
                }
                Err(_) => {}
            }
        }
    }

    // 6. Every other regular file: byte-exact SHA-256.
    counters.files_hashed += 1;
    if differ {
        let lh = sha256_file(&le.abs_path)?;
        let rh = sha256_file(&re.abs_path)?;
        let kind_note = match (l_macho, r_macho) {
            (true, false) => " (lhs is Mach-O, rhs is not)",
            (false, true) => " (rhs is Mach-O, lhs is not)",
            _ => text_note,
        };
        mismatches.push(ArchiveDiffMismatch {
            category: "content".to_string(),
            path: rel.to_string(),
            detail: format!(
                "file content differs{kind_note}: lhs={lsz}B sha256={} vs rhs={rsz}B sha256={}",
                short_hex(&lh),
                short_hex(&rh)
            ),
        });
    }
    Ok(())
}

fn compare_expanded_trees(
    lhs_root: &Path,
    rhs_root: &Path,
    is_xcarchive: bool,
    opts: &ArchiveDiffOptions,
    lhs_virtual_symlinks: &BTreeMap<String, String>,
    rhs_virtual_symlinks: &BTreeMap<String, String>,
) -> Result<ArchiveDiffReport> {
    let mut lhs_entries = BTreeMap::new();
    let mut rhs_entries = BTreeMap::new();
    let mut lhs_skipped = Vec::new();
    let mut rhs_skipped = Vec::new();
    collect_tree_entries(lhs_root, lhs_root, &mut lhs_entries, &mut lhs_skipped)?;
    collect_tree_entries(rhs_root, rhs_root, &mut rhs_entries, &mut rhs_skipped)?;
    // Symlinks recorded (not materialized) while unpacking an `.ipa` are compared by target.
    for (entries, root, links) in [
        (&mut lhs_entries, lhs_root, lhs_virtual_symlinks),
        (&mut rhs_entries, rhs_root, rhs_virtual_symlinks),
    ] {
        for (rel, target) in links {
            entries.insert(
                rel.clone(),
                TreeEntryInfo {
                    abs_path: root.join(rel),
                    kind: TreeNodeKind::Symlink {
                        target: target.clone(),
                    },
                },
            );
        }
    }

    let ignore_set: BTreeSet<&str> = opts.ignore_plist_keys.iter().map(String::as_str).collect();
    let mut mismatches = Vec::new();
    let mut normalized = Vec::new();
    for (side, skipped) in [("lhs", &lhs_skipped), ("rhs", &rhs_skipped)] {
        for rel in skipped.iter() {
            normalized.push(NormalizedDifference {
                kind: "finder_metadata".into(),
                path: rel.clone(),
                detail: format!("{side}: Finder metadata file skipped"),
            });
        }
    }

    let all_rels: BTreeSet<&str> = lhs_entries
        .keys()
        .chain(rhs_entries.keys())
        .map(String::as_str)
        .collect();

    if all_rels.is_empty() {
        mismatches.push(ArchiveDiffMismatch {
            category: "file_tree".to_string(),
            path: String::new(),
            detail: "both lhs and rhs trees are empty (refusing vacuous pass)".to_string(),
        });
    }

    let mut counters = CompareCounters {
        plists_compared: 0,
        plist_resources_compared: 0,
        plist_resources_parsed: 0,
        machos_compared: 0,
        profiles_compared: 0,
        files_hashed: 0,
    };

    for rel in all_rels {
        let (Some(le), Some(re)) = (lhs_entries.get(rel), rhs_entries.get(rel)) else {
            let detail = if lhs_entries.contains_key(rel) {
                "present only in lhs"
            } else {
                "present only in rhs"
            };
            mismatches.push(ArchiveDiffMismatch {
                category: "file_tree".to_string(),
                path: rel.to_string(),
                detail: detail.to_string(),
            });
            continue;
        };

        match (&le.kind, &re.kind) {
            (TreeNodeKind::Directory, TreeNodeKind::Directory) => {}
            (TreeNodeKind::Symlink { target: lt }, TreeNodeKind::Symlink { target: rt }) => {
                if lt != rt {
                    mismatches.push(ArchiveDiffMismatch {
                        category: "symlink_target".to_string(),
                        path: rel.to_string(),
                        detail: format!("symlink target differs: lhs='{lt}' vs rhs='{rt}'"),
                    });
                }
            }
            (
                TreeNodeKind::RegularFile {
                    executable: lexec, ..
                },
                TreeNodeKind::RegularFile {
                    executable: rexec, ..
                },
            ) => {
                if lexec != rexec {
                    mismatches.push(ArchiveDiffMismatch {
                        category: "file_mode".to_string(),
                        path: rel.to_string(),
                        detail: format!(
                            "POSIX +x mode mismatch: lhs_exec={lexec} vs rhs_exec={rexec}"
                        ),
                    });
                }
                compare_regular_files(
                    rel,
                    le,
                    re,
                    is_xcarchive,
                    &ignore_set,
                    &mut counters,
                    &mut mismatches,
                    &mut normalized,
                )?;
            }
            (lk, rk) => {
                mismatches.push(ArchiveDiffMismatch {
                    category: "file_type".to_string(),
                    path: rel.to_string(),
                    detail: format!("entry kind differs: lhs={lk:?} vs rhs={rk:?}"),
                });
            }
        }
    }

    // `.dSYM` UUID parity against executable Mach-Os inside `.xcarchive`
    let mut dsyms_checked = 0usize;
    if is_xcarchive {
        let lc = verify_archive_dsym_uuid_parity("lhs", lhs_root, &mut mismatches)?;
        let rc = verify_archive_dsym_uuid_parity("rhs", rhs_root, &mut mismatches)?;
        dsyms_checked = lc + rc;
    }

    // Optional `/usr/bin/codesign --verify --deep --strict` + entitlements comparison
    let mut codesign_bundles_checked = 0usize;
    if opts.verify_codesign {
        let lhs_bundles = discover_all_apps_and_extensions_under(lhs_root);
        for lb in lhs_bundles {
            let Ok(rel_path) = lb.strip_prefix(lhs_root) else {
                continue;
            };
            let rel_str = if rel_path.as_os_str().is_empty() {
                ".".to_string()
            } else {
                rel_path
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/")
            };
            let rb = if rel_path.as_os_str().is_empty() {
                rhs_root.to_path_buf()
            } else {
                rhs_root.join(rel_path)
            };
            if !rb.is_dir() {
                continue;
            }
            codesign_bundles_checked += 1;
            match (
                verify_and_extract_bundle_codesign(&lb),
                verify_and_extract_bundle_codesign(&rb),
            ) {
                (Ok(l_ent), Ok(r_ent)) => {
                    diff_plists_with_normalization(
                        &rel_str,
                        "codesign_entitlements",
                        "",
                        l_ent,
                        r_ent,
                        &ignore_set,
                        &|_| "ignored_plist_key",
                        &mut mismatches,
                        &mut normalized,
                    );
                }
                (Err(le_err), Ok(_)) => mismatches.push(ArchiveDiffMismatch {
                    category: "codesign_verify".to_string(),
                    path: rel_str,
                    detail: format!("lhs failed codesign verification: {le_err}"),
                }),
                (Ok(_), Err(re_err)) => mismatches.push(ArchiveDiffMismatch {
                    category: "codesign_verify".to_string(),
                    path: rel_str,
                    detail: format!("rhs failed codesign verification: {re_err}"),
                }),
                (Err(le_err), Err(re_err)) => mismatches.push(ArchiveDiffMismatch {
                    category: "codesign_verify".to_string(),
                    path: rel_str,
                    detail: format!(
                        "both lhs and rhs failed codesign verification: lhs='{le_err}', rhs='{re_err}'"
                    ),
                }),
            }
        }
    }

    if let Some(baseline) = &opts.self_diff_baseline {
        crate::archive_parity::apply_self_diff_baseline(baseline, &mut mismatches, &mut normalized);
    }

    let content_mismatches = mismatches
        .iter()
        .filter(|m| CONTENT_CATEGORIES.contains(&m.category.as_str()))
        .count();
    let structurally_equivalent = mismatches.len() == content_mismatches;
    let content_equivalent = mismatches.is_empty();
    let mut normalized_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for n in &normalized {
        *normalized_counts.entry(n.kind.as_str()).or_default() += 1;
    }
    let summary = json!({
        "lhs_entries": lhs_entries.len(),
        "rhs_entries": rhs_entries.len(),
        "plists_compared": counters.plists_compared,
        "plist_resources_compared": counters.plist_resources_compared,
        "plist_resources_compared_as_parsed_values": counters.plist_resources_parsed,
        "machos_compared": counters.machos_compared,
        "profiles_compared": counters.profiles_compared,
        "files_hashed": counters.files_hashed,
        "dsyms_checked": dsyms_checked,
        "codesign_bundles_checked": codesign_bundles_checked,
        "mismatch_count": mismatches.len(),
        "structural_mismatch_count": mismatches.len() - content_mismatches,
        "content_mismatch_count": content_mismatches,
        "normalized_counts": normalized_counts,
        "comparison_methods": COMPARISON_METHODS
            .iter()
            .map(|(files, how)| json!({ "files": files, "compared_as": how }))
            .collect::<Vec<_>>(),
        "normalization_rules": NORMALIZATION_RULES
            .iter()
            .map(|(id, what)| json!({ "id": id, "rule": what }))
            .collect::<Vec<_>>(),
    });

    Ok(ArchiveDiffReport {
        equivalent: content_equivalent,
        structurally_equivalent,
        content_equivalent,
        mismatches,
        normalized,
        summary,
    })
}

pub(crate) fn validate_confined_zip_rel_path(raw_name: &str) -> Result<PathBuf> {
    let trimmed = raw_name.trim_end_matches('/');
    if trimmed.is_empty()
        || raw_name.starts_with('/')
        || raw_name.contains('\0')
        || raw_name.contains('\\')
    {
        bail!("unsafe member path '{raw_name}' (absolute, empty, or backslash path forbidden)");
    }
    let mut rel = PathBuf::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            bail!("unsafe member path '{raw_name}' (ZIP path traversal forbidden)");
        }
        rel.push(seg);
    }
    for comp in rel.components() {
        if !matches!(comp, Component::Normal(_)) {
            bail!("unsafe member path '{raw_name}' (non-normal path component forbidden)");
        }
    }
    if rel.as_os_str().is_empty() {
        bail!("unsafe member path '{raw_name}'");
    }
    Ok(rel)
}

pub(crate) fn ensure_no_symlink_ancestors(root: &Path, dst: &Path) -> Result<()> {
    if let Ok(rm) = fs::symlink_metadata(root)
        && rm.file_type().is_symlink()
    {
        bail!(
            "staging root '{}' must not be a symbolic link",
            root.display()
        );
    }
    let rel = dst.strip_prefix(root)?;
    let mut cur = root.to_path_buf();
    for comp in rel.parent().into_iter().flat_map(|p| p.components()) {
        cur.push(comp);
        if let Ok(sm) = fs::symlink_metadata(&cur)
            && sm.file_type().is_symlink()
        {
            bail!(
                "ZIP entry traverses symlinked parent directory '{}'",
                cur.display()
            );
        }
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ZipSymlinkPolicy {
    /// Fail on any symlink member (install / upload / preflight paths).
    Reject,
    /// Materialize downward-only relative links (no `..`, not absolute: they cannot escape the
    /// stage); record every other link target without creating it. Used by the diff oracle.
    Record,
}

fn is_downward_relative_link(target: &str) -> bool {
    !target.is_empty()
        && !target.starts_with('/')
        && !target.contains('\0')
        && !target.contains('\\')
        && target
            .split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

/// Confined `.ipa` / `.zip` extractor counting **actual inflated decompressed bytes** bounded via
/// `take(limit + 1)`, capping entry count and total extracted bytes, and rejecting `..`, absolute
/// paths, and symlink entries. `._*` members are skipped only when they carry the AppleDouble
/// header (`0x00051607`); a real resource whose name starts with `._` is extracted.
pub fn unpack_ipa_confined_with_limits(
    ipa_path: &Path,
    stage_dir: &Path,
    max_entries: usize,
    max_single_entry_bytes: u64,
    max_total_bytes: u64,
) -> Result<()> {
    unpack_zip_confined_impl(
        ipa_path,
        stage_dir,
        max_entries,
        max_single_entry_bytes,
        max_total_bytes,
        ZipSymlinkPolicy::Reject,
    )
    .map(|_| ())
}

/// Returns symlink members that were recorded but not materialized (`rel path -> target`).
fn unpack_zip_confined_impl(
    ipa_path: &Path,
    stage_dir: &Path,
    max_entries: usize,
    max_single_entry_bytes: u64,
    max_total_bytes: u64,
    symlinks: ZipSymlinkPolicy,
) -> Result<BTreeMap<String, String>> {
    let mut zr = ZipArchiveReader::open(ipa_path)?;
    let entries = zr.entries().to_vec();
    if entries.len() > max_entries {
        bail!(
            "IPA archive '{}' has {} entries (exceeds safety limit {})",
            ipa_path.display(),
            entries.len(),
            max_entries
        );
    }
    if let Ok(rm) = fs::symlink_metadata(stage_dir)
        && rm.file_type().is_symlink()
    {
        bail!(
            "refusing symlinked IPA staging directory '{}'",
            stage_dir.display()
        );
    }
    fs::create_dir_all(stage_dir)?;

    let mut total_unpacked = 0u64;
    let mut recorded_links: BTreeMap<String, String> = BTreeMap::new();

    for meta in entries {
        let rel = validate_confined_zip_rel_path(&meta.name)?;
        let rel_key = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");
        if meta.is_symlink() {
            if symlinks == ZipSymlinkPolicy::Reject {
                bail!(
                    "unsafe symlink entry '{}' rejected in IPA archive '{}'",
                    meta.name,
                    ipa_path.display()
                );
            }
            let raw = zr
                .read_member_bytes_bounded(&meta, 4096)
                .with_context(|| format!("reading symlink member '{}'", meta.name))?;
            let target = String::from_utf8_lossy(&raw).into_owned();
            let dst = stage_dir.join(&rel);
            if is_downward_relative_link(&target) {
                if let Some(parent) = dst.parent() {
                    fs::create_dir_all(parent)?;
                }
                ensure_no_symlink_ancestors(stage_dir, &dst)?;
                if fs::symlink_metadata(&dst).is_ok() {
                    bail!(
                        "IPA symlink entry '{}' collides with an existing entry",
                        meta.name
                    );
                }
                #[cfg(unix)]
                std::os::unix::fs::symlink(&target, &dst)?;
                #[cfg(not(unix))]
                recorded_links.insert(rel_key, target);
            } else {
                recorded_links.insert(rel_key, target);
            }
            continue;
        }
        let dst = stage_dir.join(&rel);

        if meta.is_dir() {
            ensure_no_symlink_ancestors(stage_dir, &dst)?;
            if let Ok(existing) = fs::symlink_metadata(&dst) {
                if existing.file_type().is_symlink() || !existing.is_dir() {
                    bail!(
                        "IPA directory entry '{}' collides with non-directory at '{}'",
                        meta.name,
                        dst.display()
                    );
                }
            } else {
                fs::create_dir_all(&dst)?;
            }
            continue;
        }

        let remaining_total = max_total_bytes.saturating_sub(total_unpacked);
        let entry_cap = remaining_total.min(max_single_entry_bytes);
        if meta.uncompressed_size > entry_cap {
            bail!(
                "IPA archive '{}' entry '{}' exceeds extraction budget ({} > {} bytes)",
                ipa_path.display(),
                meta.name,
                meta.uncompressed_size,
                entry_cap
            );
        }
        // Allow tiny RFC 1951 deflate framing overhead (<= 64 bytes) when `compressed_size` slightly
        // exceeds `remaining_total`, while still bounding `DeflateDecoder` via `.take(read_cap + 1)`
        // and enforcing exact `actual_len <= entry_cap` on the inflated bytes!
        let read_cap = if meta.method == 8
            && meta.uncompressed_size <= entry_cap
            && meta.compressed_size > entry_cap
            && meta.compressed_size <= entry_cap.saturating_add(64)
            && meta.compressed_size <= max_single_entry_bytes
        {
            meta.compressed_size
        } else {
            entry_cap
        };

        let bytes = zr
            .read_member_bytes_bounded(&meta, read_cap)
            .with_context(|| {
                format!(
                    "extracting bounded member '{}' from '{}'",
                    meta.name,
                    ipa_path.display()
                )
            })?;

        let actual_len = bytes.len() as u64;
        if actual_len > max_single_entry_bytes {
            bail!(
                "IPA entry '{}' inflated size ({actual_len} bytes) exceeds {max_single_entry_bytes} byte per-entry cap",
                meta.name
            );
        }
        total_unpacked = total_unpacked
            .checked_add(actual_len)
            .ok_or_else(|| anyhow::anyhow!("IPA total unpacked byte counter overflow"))?;
        if total_unpacked > max_total_bytes {
            bail!(
                "IPA archive '{}' actual inflated size ({total_unpacked} bytes) exceeds {max_total_bytes} byte safety cap",
                ipa_path.display()
            );
        }

        // Install/preflight paths drop Finder metadata here; the diff oracle (`Record`) keeps it
        // on disk so the tree walk can list it as normalized instead of silently losing it.
        let base_name = rel.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if symlinks == ZipSymlinkPolicy::Reject
            && (base_name == ".DS_Store"
                || (base_name.starts_with("._") && bytes.starts_with(&APPLE_DOUBLE_MAGIC)))
        {
            continue;
        }

        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        ensure_no_symlink_ancestors(stage_dir, &dst)?;
        if let Ok(existing) = fs::symlink_metadata(&dst)
            && (existing.file_type().is_symlink() || existing.is_dir())
        {
            bail!(
                "IPA file entry '{}' collides with symlink or directory at '{}'",
                meta.name,
                dst.display()
            );
        }
        fs::write(&dst, &bytes)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let unix_mode = (meta.external_attr >> 16) & 0o777;
            let mode = if unix_mode != 0 {
                if (unix_mode & 0o111) != 0 {
                    0o755
                } else {
                    0o644
                }
            } else {
                0o644
            };
            fs::set_permissions(&dst, fs::Permissions::from_mode(mode))?;
        }
    }

    Ok(recorded_links)
}

/// Unpack an `.ipa` / `.zip` archive into `stage_dir` with default safety bounds
/// (`1,048,576` entries, `512 MiB` per entry, `2 GiB` total actual inflated bytes).
pub fn unpack_ipa_confined(ipa_path: &Path, stage_dir: &Path) -> Result<()> {
    unpack_ipa_confined_with_limits(
        ipa_path,
        stage_dir,
        DEFAULT_MAX_IPA_ENTRIES,
        MAX_IPA_SINGLE_ENTRY_BYTES,
        MAX_IPA_TOTAL_UNPACK_BYTES,
    )
}

/// Compare two `.xcarchive` directory bundles: structure (file tree, POSIX `+x` modes,
/// `Info.plist`s, Mach-O slices & `LC_BUILD_VERSION`, `.dSYM` `LC_UUID` parity, provisioning
/// profiles, optional codesign verification) and content (SHA-256 of every file, normalized
/// Mach-O hashes). Everything normalized away is listed in `normalized`.
pub fn diff_xcarchives(
    lhs: &Path,
    rhs: &Path,
    opts: &ArchiveDiffOptions,
) -> Result<ArchiveDiffReport> {
    if !lhs.is_dir() {
        bail!("lhs .xcarchive directory does not exist: {}", lhs.display());
    }
    if !rhs.is_dir() {
        bail!("rhs .xcarchive directory does not exist: {}", rhs.display());
    }
    let none = BTreeMap::new();
    compare_expanded_trees(lhs, rhs, true, opts, &none, &none)
}

/// What `diff_ipas` was given on one side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IpaInput {
    /// A file, unpacked as a ZIP `.ipa`.
    Ipa,
    /// An unpacked `.app` bundle directory.
    App,
}

fn classify_ipa_input(side: &str, path: &Path) -> Result<IpaInput> {
    let meta = fs::metadata(path)
        .with_context(|| format!("{side} input does not exist: {}", path.display()))?;
    if meta.is_file() {
        return Ok(IpaInput::Ipa);
    }
    let is_app = path.extension().and_then(|e| e.to_str()) == Some("app");
    if meta.is_dir() && is_app {
        return Ok(IpaInput::App);
    }
    let hint = if path.extension().and_then(|e| e.to_str()) == Some("xcarchive") {
        "; compare .xcarchive bundles with `xcloom verify diff-archive`"
    } else {
        ""
    };
    bail!(
        "{side} input {} is a directory, not an .ipa file or an .app bundle; diff-ipa compares two .ipa files or two .app directories{hint}",
        path.display()
    )
}

/// Compare two `.ipa` ZIP archives unpacked into confined temporary directories, with the same
/// structural + content checks as [`diff_xcarchives`]. Symlink members are compared by target.
/// Two unpacked `.app` bundle directories are compared in place the same way; an `.ipa` and an
/// `.app` are not mixed because their paths differ by the `Payload/` prefix.
pub fn diff_ipas(lhs: &Path, rhs: &Path, opts: &ArchiveDiffOptions) -> Result<ArchiveDiffReport> {
    match (
        classify_ipa_input("lhs", lhs)?,
        classify_ipa_input("rhs", rhs)?,
    ) {
        (IpaInput::Ipa, IpaInput::Ipa) => {}
        (IpaInput::App, IpaInput::App) => {
            let none = BTreeMap::new();
            return compare_expanded_trees(lhs, rhs, false, opts, &none, &none);
        }
        _ => bail!(
            "diff-ipa compares two .ipa files or two .app directories, not one of each: {} vs {}",
            lhs.display(),
            rhs.display()
        ),
    }
    let tmp = tempfile::tempdir().context("creating temporary directory for diff_ipas")?;
    let lhs_stage = tmp.path().join("lhs");
    let rhs_stage = tmp.path().join("rhs");
    fs::create_dir_all(&lhs_stage)?;
    fs::create_dir_all(&rhs_stage)?;

    let unpack = |ipa: &Path, stage: &Path| {
        unpack_zip_confined_impl(
            ipa,
            stage,
            DEFAULT_MAX_IPA_ENTRIES,
            DIFF_MAX_IPA_SINGLE_ENTRY_BYTES,
            DIFF_MAX_IPA_TOTAL_UNPACK_BYTES,
            ZipSymlinkPolicy::Record,
        )
    };
    let lhs_links =
        unpack(lhs, &lhs_stage).with_context(|| format!("unpacking lhs IPA {}", lhs.display()))?;
    let rhs_links =
        unpack(rhs, &rhs_stage).with_context(|| format!("unpacking rhs IPA {}", rhs.display()))?;

    compare_expanded_trees(&lhs_stage, &rhs_stage, false, opts, &lhs_links, &rhs_links)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_ipas_accepts_two_app_directories_and_names_bad_inputs() {
        let tmp = tempfile::tempdir().unwrap();
        let app = |name: &str, body: &[u8]| {
            let dir = tmp.path().join(name).join("Demo.app");
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("payload.txt"), body).unwrap();
            dir
        };
        let (a, b, c) = (app("a", b"same"), app("b", b"same"), app("c", b"changed"));
        let opts = ArchiveDiffOptions::default();
        assert!(diff_ipas(&a, &b, &opts).unwrap().equivalent);
        assert!(!diff_ipas(&a, &c, &opts).unwrap().equivalent);

        let plain = tmp.path().join("plain");
        fs::create_dir_all(&plain).unwrap();
        let err = format!("{:#}", diff_ipas(&plain, &a, &opts).unwrap_err());
        assert!(
            err.contains("is a directory, not an .ipa file or an .app bundle"),
            "{err}"
        );
        let ipa = tmp.path().join("Demo.ipa");
        fs::write(&ipa, b"PK").unwrap();
        let err = format!("{:#}", diff_ipas(&ipa, &a, &opts).unwrap_err());
        assert!(err.contains("not one of each"), "{err}");
        let err = format!(
            "{:#}",
            diff_ipas(&tmp.path().join("missing.ipa"), &ipa, &opts).unwrap_err()
        );
        assert!(err.contains("lhs input does not exist"), "{err}");
    }

    #[test]
    fn strings_resources_are_compared_by_parsed_value() {
        let tmp = tempfile::tempdir().unwrap();
        let app = |name: &str, entries: &[(&str, &str)], text: &[u8]| {
            let dir = tmp.path().join(name).join("Demo.app");
            let lproj = dir.join("en.lproj");
            fs::create_dir_all(&lproj).unwrap();
            let mut dict = Dictionary::new();
            for (k, v) in entries {
                dict.insert((*k).into(), PlistValue::String((*v).into()));
            }
            write_plist_with_format(
                &lproj.join("Localizable.strings"),
                &dict,
                PlistFormat::Binary,
            )
            .unwrap();
            fs::write(lproj.join("Legacy.strings"), text).unwrap();
            dir
        };
        let text = b"\"greeting\" = \"Hello\";\n";
        let a = app("a", &[("greeting", "Hello"), ("farewell", "Bye")], text);
        let reordered = app("b", &[("farewell", "Bye"), ("greeting", "Hello")], text);
        let changed = app("c", &[("greeting", "Hello"), ("farewell", "Later")], text);
        let text_changed = app(
            "d",
            &[("greeting", "Hello"), ("farewell", "Bye")],
            b"\"greeting\" = \"Hi\";\n",
        );
        let opts = ArchiveDiffOptions::default();

        let rep = diff_ipas(&a, &reordered, &opts).unwrap();
        assert!(rep.equivalent, "{:?}", rep.mismatches);
        let n = rep
            .normalized
            .iter()
            .find(|n| n.path.ends_with("Localizable.strings"))
            .unwrap();
        assert_eq!(n.kind, "plist_serialization");
        assert!(
            n.detail.contains("compared as parsed plist values"),
            "{}",
            n.detail
        );
        assert_eq!(rep.summary["plist_resources_compared_as_parsed_values"], 1);
        assert!(rep.summary["comparison_methods"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["files"].as_str().unwrap().contains(".strings")));

        let rep = diff_ipas(&a, &changed, &opts).unwrap();
        assert!(!rep.equivalent);
        let m = &rep.mismatches[0];
        assert_eq!(m.category, "plist_resource");
        assert!(m.detail.contains("'farewell'"), "{}", m.detail);

        let rep = diff_ipas(&a, &text_changed, &opts).unwrap();
        assert!(!rep.equivalent);
        let m = &rep.mismatches[0];
        assert!(m.path.ends_with("Legacy.strings"));
        assert!(m.detail.contains("compared as bytes"), "{}", m.detail);
    }
    #[cfg(feature = "oracle-tests")]
    use crate::zip_parallel::pack_directory_to_ipa_zip;
    use xcloom_core::plist_ext::{write_plist_with_format, PlistFormat};
    use xcloom_sign::{sign_app_tree_pure, SigningMaterial};

    fn synth_macho_with_uuid_and_minos(cputype: u32, uuid: [u8; 16], minos_packed: u32) -> Vec<u8> {
        let mut bin = vec![0u8; 0x8000];
        let ncmds: u32 = 4; // __TEXT + __LINKEDIT + LC_UUID + LC_BUILD_VERSION
        let sizeofcmds: u32 = 152 + 72 + 24 + 24;
        bin[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
        bin[4..8].copy_from_slice(&cputype.to_le_bytes());
        bin[12..16].copy_from_slice(&2u32.to_le_bytes());
        bin[16..20].copy_from_slice(&ncmds.to_le_bytes());
        bin[20..24].copy_from_slice(&sizeofcmds.to_le_bytes());
        bin[24..28].copy_from_slice(&0x0020_0085u32.to_le_bytes());

        let c0 = 32usize;
        bin[c0..c0 + 4].copy_from_slice(&0x19u32.to_le_bytes());
        bin[c0 + 4..c0 + 8].copy_from_slice(&152u32.to_le_bytes());
        bin[c0 + 8..c0 + 14].copy_from_slice(b"__TEXT");
        bin[c0 + 24..c0 + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
        bin[c0 + 32..c0 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
        bin[c0 + 48..c0 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
        bin[c0 + 56..c0 + 60].copy_from_slice(&5u32.to_le_bytes());
        bin[c0 + 60..c0 + 64].copy_from_slice(&5u32.to_le_bytes());
        bin[c0 + 64..c0 + 68].copy_from_slice(&1u32.to_le_bytes());

        let s0 = c0 + 72;
        bin[s0..s0 + 6].copy_from_slice(b"__text");
        bin[s0 + 16..s0 + 22].copy_from_slice(b"__TEXT");
        bin[s0 + 32..s0 + 40].copy_from_slice(&0x1_0000_1000u64.to_le_bytes());
        bin[s0 + 40..s0 + 48].copy_from_slice(&4u64.to_le_bytes());
        bin[s0 + 48..s0 + 52].copy_from_slice(&0x1000u32.to_le_bytes());
        bin[s0 + 52..s0 + 56].copy_from_slice(&2u32.to_le_bytes());
        bin[s0 + 64..s0 + 68].copy_from_slice(&0x8000_0400u32.to_le_bytes());
        bin[0x1000..0x1004].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());

        let c1 = 184usize;
        bin[c1..c1 + 4].copy_from_slice(&0x19u32.to_le_bytes());
        bin[c1 + 4..c1 + 8].copy_from_slice(&72u32.to_le_bytes());
        bin[c1 + 8..c1 + 18].copy_from_slice(b"__LINKEDIT");
        bin[c1 + 24..c1 + 32].copy_from_slice(&0x1_0000_4000u64.to_le_bytes());
        bin[c1 + 32..c1 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
        bin[c1 + 40..c1 + 48].copy_from_slice(&0x4000u64.to_le_bytes());
        bin[c1 + 48..c1 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
        bin[c1 + 56..c1 + 60].copy_from_slice(&1u32.to_le_bytes());
        bin[c1 + 60..c1 + 64].copy_from_slice(&1u32.to_le_bytes());

        // LC_UUID = 0x1b (24 bytes)
        let c2 = 256usize;
        bin[c2..c2 + 4].copy_from_slice(&0x1bu32.to_le_bytes());
        bin[c2 + 4..c2 + 8].copy_from_slice(&24u32.to_le_bytes());
        bin[c2 + 8..c2 + 24].copy_from_slice(&uuid);

        // LC_BUILD_VERSION = 0x32 (24 bytes): PLATFORM_IOS = 2
        let c3 = 280usize;
        bin[c3..c3 + 4].copy_from_slice(&0x32u32.to_le_bytes());
        bin[c3 + 4..c3 + 8].copy_from_slice(&24u32.to_le_bytes());
        bin[c3 + 8..c3 + 12].copy_from_slice(&2u32.to_le_bytes());
        bin[c3 + 12..c3 + 16].copy_from_slice(&minos_packed.to_le_bytes());
        bin[c3 + 16..c3 + 20].copy_from_slice(&0x0012_0000u32.to_le_bytes());
        bin
    }

    fn synth_mobileprovision_bytes(team_id: &str, app_id: &str) -> Vec<u8> {
        let xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>TeamIdentifier</key><array><string>{team_id}</string></array>
  <key>Entitlements</key><dict>
    <key>application-identifier</key><string>{team_id}.{app_id}</string>
    <key>get-task-allow</key><false/>
  </dict>
</dict></plist>"#
        );

        xcloom_test_support::cms_signed_data(xml.as_bytes())
    }

    fn build_sample_xcarchive(
        archive_dir: &Path,
        build_machine: &str,
        app_uuid: [u8; 16],
        dsym_uuid: [u8; 16],
        minos_packed: u32,
        team_id: &str,
    ) {
        let app_dir = archive_dir
            .join("Products")
            .join("Applications")
            .join("Parity.app");
        let dsym_dwarf_dir = archive_dir
            .join("dSYMs")
            .join("Parity.app.dSYM")
            .join("Contents")
            .join("Resources")
            .join("DWARF");
        fs::create_dir_all(&app_dir).unwrap();
        fs::create_dir_all(&dsym_dwarf_dir).unwrap();

        let mut root_info = Dictionary::new();
        root_info.insert("ArchiveVersion".into(), PlistValue::Integer(2.into()));
        root_info.insert("SchemeName".into(), PlistValue::String("Parity".into()));
        write_plist_with_format(
            &archive_dir.join("Info.plist"),
            &root_info,
            PlistFormat::Xml,
        )
        .unwrap();

        let exec_path = app_dir.join("Parity");
        fs::write(
            &exec_path,
            synth_macho_with_uuid_and_minos(0x0100_000c, app_uuid, minos_packed),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&exec_path, fs::Permissions::from_mode(0o755)).unwrap();
        }

        fs::write(
            app_dir.join("embedded.mobileprovision"),
            synth_mobileprovision_bytes(team_id, "com.example.parity"),
        )
        .unwrap();

        let mut app_info = Dictionary::new();
        app_info.insert(
            "CFBundleExecutable".into(),
            PlistValue::String("Parity".into()),
        );
        app_info.insert(
            "CFBundleIdentifier".into(),
            PlistValue::String("com.example.parity".into()),
        );
        app_info.insert(
            "CFBundleShortVersionString".into(),
            PlistValue::String("1.0.0".into()),
        );
        app_info.insert(
            "BuildMachineOSBuild".into(),
            PlistValue::String(build_machine.into()),
        );
        app_info.insert("LSRequiresIPhoneOS".into(), PlistValue::Boolean(true));
        write_plist_with_format(&app_dir.join("Info.plist"), &app_info, PlistFormat::Xml).unwrap();

        fs::write(
            dsym_dwarf_dir.join("Parity"),
            synth_macho_with_uuid_and_minos(0x0100_000c, dsym_uuid, minos_packed),
        )
        .unwrap();

        let mut ent = Dictionary::new();
        ent.insert(
            "application-identifier".into(),
            PlistValue::String(format!("{team_id}.com.example.parity")),
        );
        let mut ent_map = BTreeMap::new();
        ent_map.insert(app_dir.clone(), ent);
        sign_app_tree_pure(&app_dir, team_id, &ent_map, &SigningMaterial::AdHoc).unwrap();
    }

    #[cfg(feature = "oracle-tests")]
    #[test]
    fn diff_xcarchives_verifies_equivalence_allowlist_dsym_uuid_macho_and_codesign() {
        let tmp = tempfile::tempdir().unwrap();
        let uuid_a = [0x11u8; 16];
        let uuid_b = [0x22u8; 16];

        let arch_lhs = tmp.path().join("lhs.xcarchive");
        let arch_rhs = tmp.path().join("rhs.xcarchive");
        build_sample_xcarchive(
            &arch_lhs,
            "24A335",
            uuid_a,
            uuid_a,
            0x0011_0000,
            "TEAM111111",
        );
        build_sample_xcarchive(
            &arch_rhs,
            "24B9999", // different length, allowlisted via ignore_plist_keys!
            uuid_b,
            uuid_b,
            0x0011_0000,
            "TEAM111111",
        );

        let opts = ArchiveDiffOptions {
            ignore_plist_keys: vec!["BuildMachineOSBuild".to_string()],
            verify_codesign: true,
            self_diff_baseline: None,
        };
        let rep_ok = diff_xcarchives(&arch_lhs, &arch_rhs, &opts).unwrap();
        assert!(
            rep_ok.equivalent,
            "expected equivalent archives, got mismatches: {:?}",
            rep_ok.mismatches
        );

        // Without allowlisting `BuildMachineOSBuild`, diff MUST report `info_plist` mismatch!
        let rep_strict = diff_xcarchives(
            &arch_lhs,
            &arch_rhs,
            &ArchiveDiffOptions {
                ignore_plist_keys: Vec::new(),
                verify_codesign: false,
                self_diff_baseline: None,
            },
        )
        .unwrap();
        assert!(!rep_strict.equivalent);
        assert!(rep_strict
            .mismatches
            .iter()
            .any(|m| m.category == "info_plist" && m.detail.contains("BuildMachineOSBuild")));

        // Corrupt `.dSYM` UUID + `LC_BUILD_VERSION` + `TeamIdentifier` on a third archive -> must catch all 3!
        let arch_bad = tmp.path().join("bad.xcarchive");
        build_sample_xcarchive(
            &arch_bad,
            "24A335",
            uuid_a,
            [0x99u8; 16], // mismatched dSYM UUID!
            0x0010_0000,  // iOS 16.0 != 17.0!
            "TEAM999999", // mismatched provisioning TeamIdentifier & codesign entitlements!
        );
        let rep_bad = diff_xcarchives(&arch_lhs, &arch_bad, &opts).unwrap();
        assert!(!rep_bad.equivalent);
        for expected_cat in [
            "dsym_uuid",
            "macho_build_version",
            "provisioning_profile",
            "codesign_entitlements",
        ] {
            assert!(
                rep_bad
                    .mismatches
                    .iter()
                    .any(|m| m.category == expected_cat),
                "missing expected mismatch category '{expected_cat}' in {:?}",
                rep_bad.mismatches
            );
        }
    }

    #[cfg(feature = "oracle-tests")]
    #[test]
    fn diff_ipas_unpacks_via_zip_reader_and_detects_mode_and_file_drift() {
        let tmp = tempfile::tempdir().unwrap();
        let arch1 = tmp.path().join("a1.xcarchive");
        let arch2 = tmp.path().join("a2.xcarchive");
        let uuid = [0x44u8; 16];
        build_sample_xcarchive(&arch1, "24A335", uuid, uuid, 0x0011_0000, "TEAM222222");
        build_sample_xcarchive(&arch2, "24A335", uuid, uuid, 0x0011_0000, "TEAM222222");

        let stage1 = tmp.path().join("s1");
        let stage2 = tmp.path().join("s2");
        xcloom_core::fs_clone::clone_or_copy_entry(
            &arch1.join("Products/Applications/Parity.app"),
            &stage1.join("Payload/Parity.app"),
        )
        .unwrap();
        xcloom_core::fs_clone::clone_or_copy_entry(
            &arch2.join("Products/Applications/Parity.app"),
            &stage2.join("Payload/Parity.app"),
        )
        .unwrap();

        let ipa1 = tmp.path().join("one.ipa");
        let ipa2 = tmp.path().join("two.ipa");
        pack_directory_to_ipa_zip(&stage1, &["Payload"], &ipa1).unwrap();
        pack_directory_to_ipa_zip(&stage2, &["Payload"], &ipa2).unwrap();

        let opts = ArchiveDiffOptions {
            ignore_plist_keys: Vec::new(),
            verify_codesign: true,
            self_diff_baseline: None,
        };
        let eq_rep = diff_ipas(&ipa1, &ipa2, &opts).unwrap();
        assert!(
            eq_rep.equivalent,
            "identical IPAs must be equivalent: {:?}",
            eq_rep.mismatches
        );

        // Add an extra file & strip `+x` on executable in stage2 -> must fail `file_tree`, `file_mode`, and `codesign_verify`!
        fs::write(stage2.join("Payload/Parity.app/extra.json"), b"{}").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(
                stage2.join("Payload/Parity.app/Parity"),
                fs::Permissions::from_mode(0o644),
            )
            .unwrap();
        }
        let ipa3 = tmp.path().join("three.ipa");
        pack_directory_to_ipa_zip(&stage2, &["Payload"], &ipa3).unwrap();

        let drift_rep = diff_ipas(&ipa1, &ipa3, &opts).unwrap();
        assert!(!drift_rep.equivalent);
        assert!(drift_rep
            .mismatches
            .iter()
            .any(|m| m.category == "file_tree"));
        #[cfg(unix)]
        assert!(drift_rep
            .mismatches
            .iter()
            .any(|m| m.category == "file_mode"));
        assert!(drift_rep
            .mismatches
            .iter()
            .any(|m| m.category == "codesign_verify"));
    }

    fn build_raw_zip(entries: &[(&str, u16, &[u8], u32, u32)]) -> Vec<u8> {
        let mut out = Vec::with_capacity(entries.len() * 96 + 64);
        let mut cd = Vec::with_capacity(entries.len() * 64);
        for &(name, method, payload, spoofed_uncomp_sz, ext_attr) in entries {
            let lhdr_off = out.len() as u32;
            let nb = name.as_bytes();
            let crc = crc32fast::hash(payload);
            // Local file header
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            out.extend_from_slice(&spoofed_uncomp_sz.to_le_bytes());
            out.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(nb);
            out.extend_from_slice(payload);

            // Central directory header
            cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            cd.extend_from_slice(&0x031eu16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&method.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&crc.to_le_bytes());
            cd.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            cd.extend_from_slice(&spoofed_uncomp_sz.to_le_bytes());
            cd.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&ext_attr.to_le_bytes());
            cd.extend_from_slice(&lhdr_off.to_le_bytes());
            cd.extend_from_slice(nb);
        }
        let cd_off = out.len() as u32;
        out.extend_from_slice(&cd);
        let cd_len = cd.len() as u32;
        let count = entries.len() as u16;
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_len.to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn unpack_ipa_confined_rejects_spoofed_cd_deflate_bomb_symlinks_traversal_and_entry_flood() {
        use flate2::write::DeflateEncoder;
        use flate2::Compression;
        use std::io::Write;

        let tmp = tempfile::tempdir().unwrap();

        // 1. Spoofed Central Directory `uncompressed_size = 0` deflate bomb:
        //    Each entry inflates to 16 KiB while lying `uncompressed_size = 0`.
        //    With per-entry limit 32 KiB and total limit 24 KiB, entry #1 inflates 16 KiB (counted by actual bytes!)
        //    and entry #2 hits `take(8 KiB + 1)` and fails closed!
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::best());
        enc.write_all(&vec![b'Z'; 16 * 1024]).unwrap();
        let deflated_16k = enc.finish().unwrap();

        let bomb_ipa = tmp.path().join("spoofed_bomb.ipa");
        let bomb_bytes = build_raw_zip(&[
            (
                "Payload/App.app/part1.bin",
                8,
                &deflated_16k,
                0,
                0o100644 << 16,
            ),
            (
                "Payload/App.app/part2.bin",
                8,
                &deflated_16k,
                0,
                0o100644 << 16,
            ),
        ]);
        fs::write(&bomb_ipa, &bomb_bytes).unwrap();
        let bomb_err = unpack_ipa_confined_with_limits(
            &bomb_ipa,
            &tmp.path().join("stage_bomb"),
            100,
            32 * 1024,
            24 * 1024,
        )
        .unwrap_err();
        let bomb_msg = format!("{bomb_err:#}");
        assert!(
            bomb_msg.contains("safety cap") || bomb_msg.contains("budget"),
            "unexpected bomb error: {bomb_msg}"
        );

        // 2. Entry-count cap breach (`max_entries = 1` on 2-entry archive)
        let cap_err = unpack_ipa_confined_with_limits(
            &bomb_ipa,
            &tmp.path().join("stage_cap"),
            1,
            64 * 1024,
            64 * 1024,
        )
        .unwrap_err();
        assert!(cap_err.to_string().contains("exceeds safety limit"));

        // 3. Symlink entry inside `.ipa` -> rejected unconditionally!
        let sym_ipa = tmp.path().join("symlink_entry.ipa");
        let sym_bytes = build_raw_zip(&[(
            "Payload/App.app/Info.plist",
            0,
            b"../Outside.plist",
            16,
            0o120777 << 16,
        )]);
        fs::write(&sym_ipa, &sym_bytes).unwrap();
        let sym_err = unpack_ipa_confined(&sym_ipa, &tmp.path().join("stage_sym")).unwrap_err();
        assert!(sym_err.to_string().contains("symlink"));

        // 4. `..` traversal and `/etc/passwd` absolute paths -> rejected with `unsafe member path`!
        for bad_name in ["../escape.txt", "/etc/passwd", "Payload/App.app/../../pwn"] {
            let p_ipa = tmp.path().join("trav.ipa");
            fs::write(&p_ipa, build_raw_zip(&[(bad_name, 0, b"x", 1, 0)])).unwrap();
            let e = unpack_ipa_confined(&p_ipa, &tmp.path().join("stage_trav")).unwrap_err();
            assert!(
                e.to_string().contains("unsafe member path"),
                "expected unsafe member path for '{bad_name}', got: {e}"
            );
        }
    }

    #[cfg(feature = "oracle-tests")]
    fn resign_parity_app(archive: &Path, team_id: &str) {
        let app_dir = archive.join("Products/Applications/Parity.app");
        let mut ent = Dictionary::new();
        ent.insert(
            "application-identifier".into(),
            PlistValue::String(format!("{team_id}.com.example.parity")),
        );
        let mut ent_map = BTreeMap::new();
        ent_map.insert(app_dir.clone(), ent);
        sign_app_tree_pure(&app_dir, team_id, &ent_map, &SigningMaterial::AdHoc).unwrap();
    }

    #[cfg(feature = "oracle-tests")]
    #[test]
    fn diff_detects_same_size_content_drift_in_machine_code_assets_and_config() {
        let tmp = tempfile::tempdir().unwrap();
        let lhs = tmp.path().join("lhs.xcarchive");
        let rhs = tmp.path().join("rhs.xcarchive");
        let uuid = [0x31u8; 16];
        for (arch, assets, config) in [
            (&lhs, [0xAAu8; 64], "https://api.example.com/v1"),
            (&rhs, [0xABu8; 64], "https://api.exampla.com/v1"),
        ] {
            build_sample_xcarchive(arch, "24A335", uuid, uuid, 0x0011_0000, "TEAM333333");
            let app = arch.join("Products/Applications/Parity.app");
            fs::write(app.join("Assets.car"), assets).unwrap();
            fs::write(app.join("config.json"), format!("{{\"api\":\"{config}\"}}")).unwrap();
            if arch == &rhs {
                // Same-size machine-code change: `ret` -> `nop` at the start of `__text`.
                let exe = app.join("Parity");
                let mut bin = fs::read(&exe).unwrap();
                bin[0x1000..0x1004].copy_from_slice(&0xd503_201fu32.to_le_bytes());
                fs::write(&exe, bin).unwrap();
            }
            resign_parity_app(arch, "TEAM333333");
        }

        let opts = ArchiveDiffOptions {
            ignore_plist_keys: Vec::new(),
            verify_codesign: true,
            self_diff_baseline: None,
        };
        let rep = diff_xcarchives(&lhs, &rhs, &opts).unwrap();
        assert!(
            !rep.equivalent,
            "content drift must not be EQUIVALENT: {rep:?}"
        );
        assert!(!rep.content_equivalent);
        assert!(
            rep.structurally_equivalent,
            "only content differs: {:?}",
            rep.mismatches
        );
        let has = |cat: &str, path: &str| {
            rep.mismatches
                .iter()
                .any(|m| m.category == cat && m.path.ends_with(path))
        };
        assert!(
            has("macho_content", "Parity.app/Parity"),
            "{:?}",
            rep.mismatches
        );
        assert!(
            has("content", "Parity.app/Assets.car"),
            "{:?}",
            rep.mismatches
        );
        assert!(
            has("content", "Parity.app/config.json"),
            "{:?}",
            rep.mismatches
        );
        // Signature artifacts that changed because the content changed are listed, not hidden.
        assert!(rep
            .normalized
            .iter()
            .any(|n| n.kind == "code_signature_resources"));
        assert_eq!(rep.summary["content_mismatch_count"].as_u64(), Some(3));
    }

    #[test]
    fn diff_lists_every_normalized_uuid_signature_and_plist_difference() {
        let tmp = tempfile::tempdir().unwrap();
        let lhs = tmp.path().join("lhs.xcarchive");
        let rhs = tmp.path().join("rhs.xcarchive");
        build_sample_xcarchive(
            &lhs,
            "24A335",
            [0x01; 16],
            [0x01; 16],
            0x0011_0000,
            "TEAM444444",
        );
        build_sample_xcarchive(
            &rhs,
            "24B999",
            [0x02; 16],
            [0x02; 16],
            0x0011_0000,
            "TEAM444444",
        );
        let mut root = Dictionary::new();
        root.insert("ArchiveVersion".into(), PlistValue::Integer(2.into()));
        root.insert("SchemeName".into(), PlistValue::String("Parity".into()));
        root.insert(
            "CreationDate".into(),
            PlistValue::String("2026-01-01".into()),
        );
        write_plist_with_format(&lhs.join("Info.plist"), &root, PlistFormat::Xml).unwrap();
        root.insert(
            "CreationDate".into(),
            PlistValue::String("2026-02-02".into()),
        );
        write_plist_with_format(&rhs.join("Info.plist"), &root, PlistFormat::Binary).unwrap();

        let rep = diff_xcarchives(
            &lhs,
            &rhs,
            &ArchiveDiffOptions {
                ignore_plist_keys: vec!["BuildMachineOSBuild".into()],
                verify_codesign: false,
                self_diff_baseline: None,
            },
        )
        .unwrap();
        assert!(rep.equivalent, "{:?}", rep.mismatches);
        assert!(rep.structurally_equivalent && rep.content_equivalent);
        let kinds: BTreeSet<&str> = rep.normalized.iter().map(|n| n.kind.as_str()).collect();
        for k in [
            "macho_lc_uuid",
            "macho_code_signature",
            "ignored_plist_key",
            "archive_creation_date",
            "code_signature_resources",
        ] {
            assert!(
                kinds.contains(k),
                "missing normalized kind {k}: {:?}",
                rep.normalized
            );
        }
        // UUID normalization is applied to the dSYM DWARF file as well as the executable.
        assert!(rep
            .normalized
            .iter()
            .any(|n| n.kind == "macho_lc_uuid" && n.path.contains(".dSYM/")));
        let rules = rep.summary["normalization_rules"].as_array().unwrap();
        assert_eq!(rules.len(), NORMALIZATION_RULES.len());
    }

    #[test]
    fn diff_ipas_compares_symlink_targets_apple_double_and_real_dot_underscore_files() {
        let tmp = tempfile::tempdir().unwrap();
        let mk = |name: &str, link_target: &[u8], dot_cfg: &[u8]| {
            let p = tmp.path().join(name);
            let apple_double: &[u8] = &[0x00, 0x05, 0x16, 0x07, 0, 2, 0, 0, b'M', b'a', b'c'];
            fs::write(
                &p,
                build_raw_zip(&[
                    ("Payload/", 0, b"", 0, 0o040755 << 16),
                    ("Payload/App.app/", 0, b"", 0, 0o040755 << 16),
                    (
                        "Payload/App.app/Resources/data.txt",
                        0,
                        b"hello",
                        5,
                        0o100644 << 16,
                    ),
                    (
                        "Payload/App.app/Current",
                        0,
                        link_target,
                        link_target.len() as u32,
                        0o120777 << 16,
                    ),
                    (
                        "Payload/App.app/Up",
                        0,
                        b"../../outside",
                        13,
                        0o120777 << 16,
                    ),
                    (
                        "Payload/App.app/._settings",
                        0,
                        dot_cfg,
                        dot_cfg.len() as u32,
                        0o100644 << 16,
                    ),
                    (
                        "Payload/App.app/._data.txt",
                        0,
                        apple_double,
                        apple_double.len() as u32,
                        0o100644 << 16,
                    ),
                ]),
            )
            .unwrap();
            p
        };
        let a = mk("a.ipa", b"Resources/data.txt", b"mode=prod");
        let b = mk("b.ipa", b"Resources/data.txt", b"mode=prod");
        let c = mk("c.ipa", b"Resources", b"mode=test");
        let opts = ArchiveDiffOptions::default();

        let same = diff_ipas(&a, &b, &opts).unwrap();
        assert!(same.equivalent, "{:?}", same.mismatches);
        assert!(same
            .normalized
            .iter()
            .any(|n| n.kind == "finder_metadata" && n.path.ends_with("._data.txt")));

        let drift = diff_ipas(&a, &c, &opts).unwrap();
        assert!(!drift.equivalent);
        assert!(drift
            .mismatches
            .iter()
            .any(|m| m.category == "symlink_target" && m.path.ends_with("App.app/Current")));
        assert!(drift
            .mismatches
            .iter()
            .any(|m| m.category == "content" && m.path.ends_with("App.app/._settings")));

        // The escaping link was compared by target but never created on disk.
        let stage = tmp.path().join("stage");
        let links = unpack_zip_confined_impl(
            &a,
            &stage,
            DEFAULT_MAX_IPA_ENTRIES,
            MAX_IPA_SINGLE_ENTRY_BYTES,
            MAX_IPA_TOTAL_UNPACK_BYTES,
            ZipSymlinkPolicy::Record,
        )
        .unwrap();
        assert_eq!(
            links.get("Payload/App.app/Up").map(String::as_str),
            Some("../../outside")
        );
        assert!(fs::symlink_metadata(stage.join("Payload/App.app/Up")).is_err());
        assert_eq!(
            fs::read_link(stage.join("Payload/App.app/Current")).unwrap(),
            PathBuf::from("Resources/data.txt")
        );
        assert_eq!(
            fs::read(stage.join("Payload/App.app/._settings")).unwrap(),
            b"mode=prod"
        );
    }

    #[test]
    fn diff_ipas_accepts_more_than_16384_entries() {
        let tmp = tempfile::tempdir().unwrap();
        // 16,386 central-directory records (> 16,384 boundary). The reader refuses repeated
        // member names, so the bulk records are uniquely named symlinks with absolute targets:
        // the diff records those without touching the file system, which keeps this test fast.
        let links: Vec<String> = (0..16_385).map(|i| format!("Payload/l{i}")).collect();
        let mut entries: Vec<(&str, u16, &[u8], u32, u32)> = links
            .iter()
            .map(|l| (l.as_str(), 0, &b"/x"[..], 2, 0o120777 << 16))
            .collect();
        entries.push(("Payload/App.app/Info.bin", 0, b"x", 1, 0o100644 << 16));
        let raw = build_raw_zip(&entries);
        let a = tmp.path().join("big_a.ipa");
        let b = tmp.path().join("big_b.ipa");
        fs::write(&a, &raw).unwrap();
        fs::write(&b, &raw).unwrap();
        let rep = diff_ipas(&a, &b, &ArchiveDiffOptions::default()).unwrap();
        assert!(rep.equivalent, "{:?}", rep.mismatches);
    }

    #[test]
    fn diff_ipas_rejects_empty_trees_and_discovers_root_and_frameworks() {
        let tmp = tempfile::tempdir().unwrap();
        let empty_a = tmp.path().join("EmptyA.app");
        let empty_b = tmp.path().join("EmptyB.app");
        fs::create_dir_all(&empty_a).unwrap();
        fs::create_dir_all(&empty_b).unwrap();
        let rep = diff_ipas(
            &empty_a,
            &empty_b,
            &ArchiveDiffOptions {
                verify_codesign: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!rep.equivalent);
        assert!(!rep.structurally_equivalent);
        assert!(
            rep.mismatches
                .iter()
                .any(|m| m.category == "file_tree" && m.detail.contains("empty")),
            "empty tree pair must fail closed: {:?}",
            rep.mismatches
        );

        let app = tmp.path().join("Sample.app");
        let fw = app.join("Frameworks/CoreKit.framework");
        let ext = app.join("PlugIns/Widget.appex");
        fs::create_dir_all(&fw).unwrap();
        fs::create_dir_all(&ext).unwrap();
        for b in [&app, &fw, &ext] {
            fs::write(
                b.join("Info.plist"),
                b"<plist version=\"1.0\"><dict/></plist>",
            )
            .unwrap();
        }
        let found: Vec<PathBuf> = discover_all_apps_and_extensions_under(&app);
        assert!(found.contains(&app), "missing root .app: {found:?}");
        assert!(found.contains(&fw), "missing nested framework: {found:?}");
        assert!(found.contains(&ext), "missing nested appex: {found:?}");
    }

    #[test]
    fn diff_ipas_detects_macho_load_commands_and_simulator_entitlements_section() {
        fn synth_macho(
            filetype: u32,
            rpath: &str,
            dylib_cmd: u32,
            entitlements_xml: Option<&str>,
        ) -> Vec<u8> {
            fn align8(n: usize) -> usize {
                (n + 7) & !7
            }
            let mut cmds = Vec::new();
            let mut ncmds = 0u32;

            // LC_RPATH (0x8000_001c)
            let rp_bytes = rpath.as_bytes();
            let rp_size = align8(12 + rp_bytes.len() + 1) as u32;
            cmds.extend_from_slice(&0x8000_001cu32.to_le_bytes());
            cmds.extend_from_slice(&rp_size.to_le_bytes());
            cmds.extend_from_slice(&12u32.to_le_bytes());
            cmds.extend_from_slice(rp_bytes);
            cmds.resize(cmds.len() + (rp_size as usize - 12 - rp_bytes.len()), 0);
            ncmds += 1;

            // dylib load command (LC_LOAD_DYLIB=0xc or LC_LOAD_WEAK_DYLIB=0x8000_0018)
            let dl_bytes = b"@rpath/Kit.framework/Kit";
            let dl_size = align8(24 + dl_bytes.len() + 1) as u32;
            cmds.extend_from_slice(&dylib_cmd.to_le_bytes());
            cmds.extend_from_slice(&dl_size.to_le_bytes());
            cmds.extend_from_slice(&24u32.to_le_bytes());
            cmds.extend_from_slice(&0u32.to_le_bytes());
            cmds.extend_from_slice(&0x0001_0000u32.to_le_bytes());
            cmds.extend_from_slice(&0x0001_0000u32.to_le_bytes());
            cmds.extend_from_slice(dl_bytes);
            cmds.resize(cmds.len() + (dl_size as usize - 24 - dl_bytes.len()), 0);
            ncmds += 1;

            let mut seg_payload = Vec::new();
            if let Some(xml) = entitlements_xml {
                let ent_bytes = xml.as_bytes();
                let seg_cmd_size = 72u32 + 80u32;
                let data_off = (32 + cmds.len() + seg_cmd_size as usize) as u32;
                cmds.extend_from_slice(&0x19u32.to_le_bytes()); // LC_SEGMENT_64
                cmds.extend_from_slice(&seg_cmd_size.to_le_bytes());
                let mut segname = [0u8; 16];
                segname[..6].copy_from_slice(b"__TEXT");
                cmds.extend_from_slice(&segname);
                cmds.extend_from_slice(&0x1_0000_0000u64.to_le_bytes());
                cmds.extend_from_slice(&0x4000u64.to_le_bytes());
                cmds.extend_from_slice(&0u64.to_le_bytes());
                cmds.extend_from_slice(&(data_off as u64 + ent_bytes.len() as u64).to_le_bytes());
                cmds.extend_from_slice(&5u32.to_le_bytes());
                cmds.extend_from_slice(&5u32.to_le_bytes());
                cmds.extend_from_slice(&1u32.to_le_bytes());
                cmds.extend_from_slice(&0u32.to_le_bytes());
                let mut sectname = [0u8; 16];
                sectname[..14].copy_from_slice(b"__entitlements");
                cmds.extend_from_slice(&sectname);
                cmds.extend_from_slice(&segname);
                cmds.extend_from_slice(&0x1_0000_1000u64.to_le_bytes());
                cmds.extend_from_slice(&(ent_bytes.len() as u64).to_le_bytes());
                cmds.extend_from_slice(&data_off.to_le_bytes());
                cmds.extend_from_slice(&0u32.to_le_bytes());
                cmds.extend_from_slice(&0u32.to_le_bytes());
                cmds.extend_from_slice(&0u32.to_le_bytes());
                cmds.extend_from_slice(&0u32.to_le_bytes());
                cmds.extend_from_slice(&0u32.to_le_bytes());
                cmds.extend_from_slice(&0u32.to_le_bytes());
                cmds.extend_from_slice(&0u32.to_le_bytes());
                ncmds += 1;
                seg_payload.extend_from_slice(ent_bytes);
            }

            let mut out = Vec::new();
            out.extend_from_slice(&0xfeed_facfu32.to_le_bytes()); // MH_MAGIC_64
            out.extend_from_slice(&0x0100_000cu32.to_le_bytes()); // arm64
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&filetype.to_le_bytes());
            out.extend_from_slice(&ncmds.to_le_bytes());
            out.extend_from_slice(&(cmds.len() as u32).to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&cmds);
            out.extend_from_slice(&seg_payload);
            out
        }

        let tmp = tempfile::tempdir().unwrap();
        let app_a = tmp.path().join("A.app");
        let app_b = tmp.path().join("B.app");
        fs::create_dir_all(&app_a).unwrap();
        fs::create_dir_all(&app_b).unwrap();

        let xml_a = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>application-identifier</key><string>TEAM1.com.example.a</string></dict></plist>"#;
        let xml_b = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>application-identifier</key><string>TEAM1.com.example.a</string><key>com.apple.security.application-groups</key><array><string>group.a</string></array></dict></plist>"#;

        // Strong vs weak dylib, different LC_RPATH, and different __TEXT,__entitlements XML payload.
        fs::write(
            app_a.join("App"),
            synth_macho(2, "@executable_path/Frameworks", 0x0000_000c, Some(xml_a)),
        )
        .unwrap();
        fs::write(
            app_b.join("App"),
            synth_macho(2, "@loader_path/Frameworks", 0x8000_0018, Some(xml_b)),
        )
        .unwrap();

        let rep = diff_ipas(
            &app_a,
            &app_b,
            &ArchiveDiffOptions {
                verify_codesign: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!rep.structurally_equivalent);
        assert!(
            rep.mismatches
                .iter()
                .any(|m| m.category == "macho_load_commands" && m.detail.contains("LC_RPATH")),
            "expected LC_RPATH mismatch: {:?}",
            rep.mismatches
        );
        assert!(
            rep.mismatches
                .iter()
                .any(|m| m.category == "macho_load_commands" && m.detail.contains("dylib")),
            "expected dylib load-kind mismatch: {:?}",
            rep.mismatches
        );
        assert!(
            rep.mismatches
                .iter()
                .any(|m| m.category == "entitlements_section"
                    && m.detail.contains("com.apple.security.application-groups")),
            "expected entitlements_section mismatch even with verify_codesign=false: {:?}",
            rep.mismatches
        );
    }

    /// Differential check of the Mach-O normalization against real `clang` output and real
    /// `/usr/bin/codesign` re-signing (identifiers of different length change the signature
    /// size and `__LINKEDIT`), cached once per test binary.
    #[cfg(all(target_os = "macos", feature = "oracle-tests"))]
    mod apple_codesign_differential {
        use super::*;
        use std::process::Command;
        use std::sync::OnceLock;

        struct Bins {
            _dir: tempfile::TempDir,
            ret1: PathBuf,
            ret2: PathBuf,
        }

        fn bins() -> &'static Bins {
            static B: OnceLock<Bins> = OnceLock::new();
            B.get_or_init(|| {
                let dir = tempfile::tempdir().unwrap();
                let build = |val: u32| {
                    let src = dir.path().join(format!("m{val}.c"));
                    fs::write(&src, format!("int main(void) {{ return {val}; }}\n")).unwrap();
                    let out = dir.path().join(format!("ret{val}"));
                    let st = Command::new("/usr/bin/xcrun")
                        .args(["clang", "-O1", "-o"])
                        .arg(&out)
                        .arg(&src)
                        .status()
                        .unwrap();
                    assert!(st.success());
                    out
                };
                let (ret1, ret2) = std::thread::scope(|s| {
                    let r1 = s.spawn(|| build(1));
                    let r2 = build(2);
                    (r1.join().unwrap(), r2)
                });
                Bins {
                    _dir: dir,
                    ret1,
                    ret2,
                }
            })
        }

        fn codesign(path: &Path, ident: &str) {
            let out = Command::new("/usr/bin/codesign")
                .args(["--force", "--sign", "-", "--identifier", ident])
                .arg(path)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }

        #[test]
        fn codesign_resigned_binary_is_content_equal_but_different_code_is_not() {
            let b = bins();
            let tmp = tempfile::tempdir().unwrap();
            let lhs = tmp.path().join("l.xcarchive/Products/Applications/T.app");
            let rhs = tmp.path().join("r.xcarchive/Products/Applications/T.app");
            fs::create_dir_all(&lhs).unwrap();
            fs::create_dir_all(&rhs).unwrap();
            fs::copy(&b.ret1, lhs.join("T")).unwrap();
            fs::copy(&b.ret1, rhs.join("T")).unwrap();
            codesign(&lhs.join("T"), "a");
            codesign(
                &rhs.join("T"),
                "com.example.a.much.longer.identifier.string",
            );
            assert_ne!(
                fs::read(lhs.join("T")).unwrap(),
                fs::read(rhs.join("T")).unwrap()
            );

            let opts = ArchiveDiffOptions::default();
            let l_root = tmp.path().join("l.xcarchive");
            let r_root = tmp.path().join("r.xcarchive");
            let rep = diff_xcarchives(&l_root, &r_root, &opts).unwrap();
            assert!(rep.equivalent, "{:?}", rep.mismatches);
            assert!(rep
                .normalized
                .iter()
                .any(|n| n.kind == "macho_code_signature" && n.path.ends_with("T.app/T")));

            // `return 1` vs `return 2`: same size, different machine code (and LC_UUID).
            fs::copy(&b.ret2, rhs.join("T")).unwrap();
            assert_eq!(
                fs::metadata(lhs.join("T")).unwrap().len() > 0,
                fs::metadata(rhs.join("T")).unwrap().len() > 0
            );
            let rep2 = diff_xcarchives(&l_root, &r_root, &opts).unwrap();
            assert!(!rep2.equivalent);
            assert!(rep2.structurally_equivalent, "{:?}", rep2.mismatches);
            assert!(rep2
                .mismatches
                .iter()
                .any(|m| m.category == "macho_content" && m.path.ends_with("T.app/T")));
        }
    }
}
