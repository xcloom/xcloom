use super::parse::enumerate_macho_file_slices;
use super::{
    arch_name, cstr_nul_trimmed, is_thin_macho_magic, read_u32, read_u64, CSMAGIC_CODEDIRECTORY,
    CSMAGIC_EMBEDDED_DER_ENTITLEMENTS, CSMAGIC_EMBEDDED_ENTITLEMENTS, CSMAGIC_EMBEDDED_SIGNATURE,
    CSSLOT_CODEDIRECTORY, CSSLOT_DER_ENTITLEMENTS, CSSLOT_ENTITLEMENTS, FAT_CIGAM, FAT_CIGAM_64,
    FAT_MAGIC, FAT_MAGIC_64, LC_CODE_SIGNATURE, LC_LAZY_LOAD_DYLIB, LC_LOAD_DYLIB,
    LC_LOAD_UPWARD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_SEGMENT, LC_SEGMENT_64,
    LC_SYMTAB, MH_CIGAM, MH_CIGAM_64, MH_MAGIC, MH_MAGIC_64,
};
use anyhow::{bail, Context, Result};
use der::asn1::AnyRef;
use der::{Decode, Reader, SliceReader, Tag, TagNumber, Tagged};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const MAX_SUPERBLOB_BYTES: u64 = 32 * 1024 * 1024;
const MAX_DER_ENTITLEMENTS_DEPTH: usize = 16;

/// Multi-slice embedded Apple code-signature metadata (`CS_SuperBlob` `0xfade0cc0`) extracted
/// via bounded `File` + `Seek` I/O across Thin 32/64, `FAT_MAGIC`, and `FAT_MAGIC_64` binaries.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MachoSignatureMetadata {
    pub entitlements: Option<plist::Dictionary>,
    pub all_entitlements: Vec<plist::Dictionary>,
    pub all_der_entitlements: Vec<plist::Dictionary>,
    pub team_id: String,
    pub any_get_task_allow: bool,
}

fn dict_has_get_task_allow(d: &plist::Dictionary) -> bool {
    d.get("get-task-allow")
        .or_else(|| d.get("com.apple.security.get-task-allow"))
        .and_then(|v| v.as_boolean())
        .unwrap_or(false)
}

/// `[16] IMPLICIT SET OF` key-value pairs: the dictionary container in CoreEntitlements DER.
const DER_DICT_TAG: Tag = Tag::ContextSpecific {
    constructed: true,
    number: TagNumber(16),
};

/// `[APPLICATION 16]`: the CoreEntitlements root (`version`, `dictionary`).
const DER_ROOT_TAG: Tag = Tag::Application {
    constructed: true,
    number: TagNumber(16),
};

fn der_err(e: der::Error) -> anyhow::Error {
    anyhow::anyhow!("malformed CoreEntitlements DER: {e}")
}

/// Every TLV in `bytes`, in order, decoded with strict DER rules (definite minimal lengths,
/// no trailing partial TLV).
fn der_items(bytes: &[u8]) -> Result<Vec<AnyRef<'_>>> {
    let mut reader = SliceReader::new(bytes).map_err(der_err)?;
    let mut items = Vec::new();
    while !reader.is_finished() {
        items.push(AnyRef::decode(&mut reader).map_err(der_err)?);
    }
    Ok(items)
}

fn parse_der_entitlement_value(item: AnyRef<'_>, depth: usize) -> Result<plist::Value> {
    if depth > MAX_DER_ENTITLEMENTS_DEPTH {
        bail!("ASN.1 DER entitlements nesting exceeds {MAX_DER_ENTITLEMENTS_DEPTH}");
    }
    Ok(match item.tag() {
        Tag::Boolean => plist::Value::Boolean(item.decode_as::<bool>().map_err(der_err)?),
        Tag::Integer => plist::Value::Integer(item.decode_as::<i64>().map_err(der_err)?.into()),
        Tag::OctetString => plist::Value::Data(item.value().to_vec()),
        Tag::Utf8String | Tag::PrintableString | Tag::Ia5String => {
            plist::Value::String(der_utf8(item, "string")?.to_string())
        }
        Tag::Sequence => plist::Value::Array(
            der_items(item.value())?
                .into_iter()
                .map(|elem| parse_der_entitlement_value(elem, depth + 1))
                .collect::<Result<_>>()?,
        ),
        Tag::Set | DER_DICT_TAG => {
            plist::Value::Dictionary(parse_der_dict_entries(item.value(), depth + 1)?)
        }
        other => bail!("unsupported ASN.1 DER tag {other} in CoreEntitlements blob"),
    })
}

fn der_utf8<'a>(item: AnyRef<'a>, what: &str) -> Result<&'a str> {
    std::str::from_utf8(item.value())
        .map_err(|e| anyhow::anyhow!("invalid UTF-8 in CoreEntitlements {what}: {e}"))
}

fn parse_der_dict_entries(body: &[u8], depth: usize) -> Result<plist::Dictionary> {
    if depth > MAX_DER_ENTITLEMENTS_DEPTH {
        bail!("ASN.1 DER entitlements dictionary nesting exceeds {MAX_DER_ENTITLEMENTS_DEPTH}");
    }
    let mut dict = plist::Dictionary::new();
    for pair in der_items(body)? {
        if pair.tag() != Tag::Sequence {
            bail!(
                "expected ASN.1 SEQUENCE for CoreEntitlements key-value pair, got {}",
                pair.tag()
            );
        }
        let [key, value] = der_items(pair.value())?[..] else {
            bail!("CoreEntitlements key-value SEQUENCE must hold exactly a key and a value");
        };
        if !matches!(
            key.tag(),
            Tag::Utf8String | Tag::PrintableString | Tag::Ia5String
        ) {
            bail!(
                "expected ASN.1 string tag for CoreEntitlements key, got {}",
                key.tag()
            );
        }
        let key_str = der_utf8(key, "key")?;
        let val = parse_der_entitlement_value(value, depth + 1)?;
        if let Some(prev) = dict.get(key_str)
            && prev != &val
        {
            bail!("conflicting duplicate CoreEntitlements DER key '{key_str}'");
        }
        dict.insert(key_str.to_string(), val);
    }
    Ok(dict)
}

/// Strictly decode an Apple CoreEntitlements ASN.1 DER payload (`0xfade7172` body after 8-byte `CS_Blob` header)
/// into a `plist::Dictionary`, failing closed on malformed/truncated/non-canonical ASN.1, trailing bytes,
/// or unsupported tags.
pub fn decode_der_entitlements_to_plist(raw_der: &[u8]) -> Result<plist::Dictionary> {
    if raw_der.is_empty() {
        bail!("empty CoreEntitlements DER payload");
    }
    let root = AnyRef::from_der(raw_der).map_err(der_err)?;
    if root.tag() != DER_ROOT_TAG && root.tag() != Tag::Sequence {
        bail!(
            "unexpected CoreEntitlements DER outer tag {} (expected [APPLICATION 16])",
            root.tag()
        );
    }
    let [version, container] = der_items(root.value())?[..] else {
        bail!("CoreEntitlements DER root must hold exactly a version and a dictionary");
    };
    if !matches!(version.decode_as::<u8>(), Ok(1 | 2)) {
        bail!("invalid CoreEntitlements DER version {version:?}");
    }
    if !matches!(container.tag(), Tag::Sequence | Tag::Set | DER_DICT_TAG) {
        bail!(
            "unexpected CoreEntitlements DER container tag {}",
            container.tag()
        );
    }
    parse_der_dict_entries(container.value(), 0)
}

/// Ensure XML (`0xfade7171`) and DER (`0xfade7172`) entitlements agree on `get-task-allow` /
/// `com.apple.security.get-task-allow` (both effective boolean value and explicit key values).
pub fn verify_xml_and_der_entitlements_consistency(
    xml_dict: &plist::Dictionary,
    der_dict: &plist::Dictionary,
) -> Result<()> {
    if dict_has_get_task_allow(xml_dict) != dict_has_get_task_allow(der_dict)
        || xml_dict.get("get-task-allow") != der_dict.get("get-task-allow")
        || xml_dict.get("com.apple.security.get-task-allow")
            != der_dict.get("com.apple.security.get-task-allow")
    {
        bail!(
            "CSSLOT_DER_ENTITLEMENTS (0xfade7172) disagrees with CSSLOT_ENTITLEMENTS (0xfade7171) on get-task-allow"
        );
    }
    Ok(())
}

type ParsedSuperBlobInfo = (Option<plist::Dictionary>, Option<plist::Dictionary>, String);

pub(crate) fn parse_superblob_bytes(sb: &[u8]) -> Result<ParsedSuperBlobInfo> {
    if sb.len() < 12 {
        bail!(
            "CS_SuperBlob shorter than 12-byte header ({} bytes)",
            sb.len()
        );
    }
    let sb_magic = read_u32(sb, 0, true)?;
    if sb_magic != CSMAGIC_EMBEDDED_SIGNATURE {
        bail!("unexpected CS_SuperBlob magic {sb_magic:#x}");
    }
    let declared_len = read_u32(sb, 4, true)? as usize;
    let effective_len = declared_len.min(sb.len());
    if effective_len < 12 {
        bail!("CS_SuperBlob declared length {declared_len} < 12");
    }
    let sb = &sb[..effective_len];
    let count = read_u32(sb, 8, true)? as usize;
    if count > 256 {
        bail!("unreasonable CS_SuperBlob blob count {count}");
    }
    let index_end = count
        .checked_mul(8)
        .and_then(|v| v.checked_add(12))
        .ok_or_else(|| anyhow::anyhow!("CS_SuperBlob index overflow"))?;
    if index_end > sb.len() {
        bail!("truncated CS_SuperBlob index ({index_end} > {})", sb.len());
    }

    let mut ent_dict: Option<plist::Dictionary> = None;
    let mut der_ent_dict: Option<plist::Dictionary> = None;
    let mut team = String::new();

    for i in 0..count {
        let idx_off = 12 + i * 8;
        let stype = read_u32(sb, idx_off, true)?;
        let soff = read_u32(sb, idx_off + 4, true)? as usize;
        let hdr_end = soff
            .checked_add(8)
            .ok_or_else(|| anyhow::anyhow!("CS_Blob offset overflow"))?;
        if hdr_end > sb.len() {
            bail!(
                "CS_Blob header at {soff} exceeds SuperBlob length {}",
                sb.len()
            );
        }
        let bmagic = read_u32(sb, soff, true)?;
        let slen = read_u32(sb, soff + 4, true)? as usize;
        if slen < 8 {
            bail!("invalid CS_Blob length {slen} at {soff}");
        }
        let bend = soff
            .checked_add(slen)
            .ok_or_else(|| anyhow::anyhow!("CS_Blob range overflow"))?;
        if bend > sb.len() {
            bail!(
                "CS_Blob range {soff}..{bend} exceeds SuperBlob length {}",
                sb.len()
            );
        }
        let blob = &sb[soff..bend];

        let is_code_dir = (stype == CSSLOT_CODEDIRECTORY || (0x1000..0x1010).contains(&stype))
            && bmagic == CSMAGIC_CODEDIRECTORY;
        if is_code_dir && blob.len() >= 52 {
            let version = read_u32(blob, 8, true)?;
            if version >= 0x20200 && team.is_empty() {
                let team_off = read_u32(blob, 48, true)? as usize;
                if team_off > 0
                    && team_off < blob.len()
                    && let Some(nul_pos) = blob[team_off..].iter().position(|&b| b == 0)
                {
                    let candidate =
                        String::from_utf8_lossy(&blob[team_off..team_off + nul_pos]).into_owned();
                    if !candidate.is_empty() {
                        team = candidate;
                    }
                }
            }
        } else if stype == CSSLOT_ENTITLEMENTS || bmagic == CSMAGIC_EMBEDDED_ENTITLEMENTS {
            if bmagic != CSMAGIC_EMBEDDED_ENTITLEMENTS {
                bail!("invalid CSSLOT_ENTITLEMENTS magic {bmagic:#x}");
            }
            if blob.len() > 8 {
                let raw_ent = &blob[8..];
                let trimmed_ent = if raw_ent.starts_with(b"bplist") {
                    raw_ent
                } else {
                    let end = raw_ent.iter().rposition(|&b| b != 0).map_or(0, |p| p + 1);
                    &raw_ent[..end]
                };
                if !trimmed_ent.is_empty() {
                    match plist::Value::from_reader(std::io::Cursor::new(trimmed_ent)) {
                        Ok(plist::Value::Dictionary(d)) => {
                            ent_dict = Some(d);
                        }
                        Ok(_) => {
                            bail!("embedded Mach-O entitlements plist root is not a Dictionary")
                        }
                        Err(e) => bail!("corrupt embedded Mach-O entitlements plist: {e}"),
                    }
                }
            }
        } else if stype == CSSLOT_DER_ENTITLEMENTS || bmagic == CSMAGIC_EMBEDDED_DER_ENTITLEMENTS {
            if bmagic != CSMAGIC_EMBEDDED_DER_ENTITLEMENTS {
                bail!("invalid CSSLOT_DER_ENTITLEMENTS magic {bmagic:#x}");
            }
            if blob.len() <= 8 {
                bail!("empty CSSLOT_DER_ENTITLEMENTS (0xfade7172) payload");
            }
            let decoded_der = decode_der_entitlements_to_plist(&blob[8..])?;
            der_ent_dict = Some(decoded_der);
        }
    }

    if let (Some(xml_d), Some(der_d)) = (&ent_dict, &der_ent_dict) {
        verify_xml_and_der_entitlements_consistency(xml_d, der_d)?;
    }

    Ok((ent_dict, der_ent_dict, team))
}

/// Extract embedded `CS_SuperBlob` entitlements (XML, Binary `bplist00`, & ASN.1 DER `0xfade7172`)
/// and `CodeDirectory` Team ID across ALL slices of a Thin or Universal (`FAT_MAGIC` / `FAT_MAGIC_64`)
/// Mach-O file via bounded `File` + `Seek` (never reading multi-hundred-MB `__TEXT` sections into RAM).
/// Returns `Ok(None)` when the Mach-O is valid but unsigned (no `LC_CODE_SIGNATURE` SuperBlob).
pub fn extract_macho_superblob_metadata(path: &Path) -> Result<Option<MachoSignatureMetadata>> {
    let mut f = File::open(path).with_context(|| format!("opening Mach-O {}", path.display()))?;
    let slices = enumerate_macho_file_slices(&mut f)?;

    let mut saw_superblob = false;
    let mut primary_arm_ent: Option<plist::Dictionary> = None;
    let mut fallback_ent: Option<plist::Dictionary> = None;
    let mut primary_arm_team = String::new();
    let mut fallback_team = String::new();
    let mut all_entitlements = Vec::new();
    let mut all_der_entitlements = Vec::new();
    let mut any_get_task_allow = false;

    for (slice_off, slice_sz) in slices {
        f.seek(SeekFrom::Start(slice_off))?;
        let mut hdr = [0u8; 32];
        f.read_exact(&mut hdr[..28])?;
        let raw_be = u32::from_be_bytes(hdr[0..4].try_into().unwrap());
        let (is_64, be) = is_thin_macho_magic(raw_be)
            .ok_or_else(|| anyhow::anyhow!("unrecognized slice Mach-O magic {raw_be:#x}"))?;
        let hdr_size = if is_64 {
            f.read_exact(&mut hdr[28..32])?;
            32usize
        } else {
            28usize
        };

        let cputype = read_u32(&hdr, 4, be)?;
        let cpusubtype = read_u32(&hdr, 8, be)?;
        let ncmds = read_u32(&hdr, 16, be)? as usize;
        let sizeofcmds = read_u32(&hdr, 20, be)? as usize;
        if sizeofcmds > 16 * 1024 * 1024 {
            bail!("unreasonable Mach-O sizeofcmds {sizeofcmds}");
        }
        let cmds_end_in_slice = (hdr_size as u64)
            .checked_add(sizeofcmds as u64)
            .ok_or_else(|| anyhow::anyhow!("Mach-O sizeofcmds overflow"))?;
        if cmds_end_in_slice > slice_sz {
            bail!("Mach-O sizeofcmds ({sizeofcmds}) exceeds slice size ({slice_sz})");
        }
        let arch = arch_name(cputype, cpusubtype);
        let is_arm64_family = matches!(arch.as_str(), "arm64" | "arm64e");

        let mut cmds_buf = vec![0u8; sizeofcmds];
        f.read_exact(&mut cmds_buf)?;

        let mut off = 0usize;
        let mut cs_range: Option<(u64, u64)> = None;
        for _ in 0..ncmds {
            if off.checked_add(8).is_none_or(|end| end > cmds_buf.len()) {
                bail!("truncated Mach-O load command at {off}");
            }
            let cmd = read_u32(&cmds_buf, off, be)?;
            let cmdsize = read_u32(&cmds_buf, off + 4, be)? as usize;
            let cmd_end = off
                .checked_add(cmdsize)
                .ok_or_else(|| anyhow::anyhow!("Mach-O cmdsize overflow"))?;
            if cmdsize < 8 || cmd_end > cmds_buf.len() {
                bail!("invalid Mach-O cmdsize {cmdsize} at {off}");
            }
            if cmd == LC_CODE_SIGNATURE && cmdsize >= 16 {
                let cs_off = read_u32(&cmds_buf, off + 8, be)? as u64;
                let cs_sz = read_u32(&cmds_buf, off + 12, be)? as u64;
                cs_range = Some((cs_off, cs_sz));
                break;
            }
            off = cmd_end;
        }

        let Some((cs_off, cs_sz)) = cs_range else {
            continue;
        };
        if cs_sz < 12 {
            continue;
        }
        if cs_sz > MAX_SUPERBLOB_BYTES {
            bail!("LC_CODE_SIGNATURE datasize {cs_sz} exceeds {MAX_SUPERBLOB_BYTES}-byte limit");
        }
        let cs_end_in_slice = cs_off
            .checked_add(cs_sz)
            .ok_or_else(|| anyhow::anyhow!("LC_CODE_SIGNATURE range overflow"))?;
        if cs_end_in_slice > slice_sz {
            bail!(
                "LC_CODE_SIGNATURE range {cs_off}..{cs_end_in_slice} exceeds slice size {slice_sz}"
            );
        }
        let abs_cs_off = slice_off
            .checked_add(cs_off)
            .ok_or_else(|| anyhow::anyhow!("LC_CODE_SIGNATURE file offset overflow"))?;

        f.seek(SeekFrom::Start(abs_cs_off))?;
        let mut sb_buf = vec![0u8; cs_sz as usize];
        f.read_exact(&mut sb_buf)?;
        if u32::from_be_bytes(sb_buf[0..4].try_into().unwrap()) != CSMAGIC_EMBEDDED_SIGNATURE {
            continue;
        }
        let (ent_opt, der_ent_opt, slice_team) = parse_superblob_bytes(&sb_buf)?;
        saw_superblob = true;

        if !slice_team.is_empty() {
            if is_arm64_family && primary_arm_team.is_empty() {
                primary_arm_team = slice_team;
            } else if fallback_team.is_empty() {
                fallback_team = slice_team;
            }
        }
        if let Some(ref dd) = der_ent_opt {
            if dict_has_get_task_allow(dd) {
                any_get_task_allow = true;
            }
            all_der_entitlements.push(dd.clone());
        }
        let effective_slice_ent = ent_opt.or(der_ent_opt);
        if let Some(d) = effective_slice_ent {
            if dict_has_get_task_allow(&d) {
                any_get_task_allow = true;
            }
            if is_arm64_family && primary_arm_ent.is_none() {
                primary_arm_ent = Some(d.clone());
            } else if fallback_ent.is_none() {
                fallback_ent = Some(d.clone());
            }
            all_entitlements.push(d);
        }
    }

    if !saw_superblob {
        return Ok(None);
    }

    let entitlements = primary_arm_ent.or(fallback_ent);
    let team_id = if !primary_arm_team.is_empty() {
        primary_arm_team
    } else {
        fallback_team
    };

    Ok(Some(MachoSignatureMetadata {
        entitlements,
        all_entitlements,
        all_der_entitlements,
        team_id,
        any_get_task_allow,
    }))
}

/// Finding emitted by the Guideline 2.5.2 XCLoom-residue scanner: XCLoom hot-reload / tunnel agent
/// markers, Swift dynamic-replacement sections and chain entries. It does not detect `dlopen` of
/// downloaded code, JIT, or interpreters.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AppStore252Finding {
    pub kind: String,
    pub detail: String,
}

/// [`AppStore252Finding::kind`] of a Swift dynamic-replacement chain entry (`$s...TX` / `Tx` in a
/// `__DATA*` section). `-enable-implicit-dynamic` (XCLoom hot-reload Debug builds) emits one per
/// function; explicitly `dynamic` declarations emit the same entry, so the kind alone cannot say
/// which one produced it.
pub const SWIFT_DYNAMIC_REPLACEMENT_KIND: &str = "swift_implicit_dynamic";

pub(crate) fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack.windows(needle.len()).any(|w| w == needle)
}

fn push_unique_252_finding(out: &mut Vec<AppStore252Finding>, finding: AppStore252Finding) {
    if !out.contains(&finding) {
        out.push(finding);
    }
}

fn dylib_cmd_label(cmd: u32) -> &'static str {
    match cmd {
        LC_LOAD_DYLIB => "LC_LOAD_DYLIB",
        LC_LOAD_WEAK_DYLIB => "LC_LOAD_WEAK_DYLIB",
        LC_REEXPORT_DYLIB => "LC_REEXPORT_DYLIB",
        LC_LAZY_LOAD_DYLIB => "LC_LAZY_LOAD_DYLIB",
        LC_LOAD_UPWARD_DYLIB => "LC_LOAD_UPWARD_DYLIB",
        _ => "LC_LOAD_DYLIB",
    }
}

/// Canonical XCLoom development-time dylib / framework identifiers forbidden in App Store builds
/// (checked in both Mach-O `LC_LOAD_*DYLIB` load commands and embedded bundle filenames).
pub const XCLOOM_252_FORBIDDEN_DYLIB_MARKERS: [&str; 11] = [
    "XCLoomHotAgent",
    "XCLoomHotKernel",
    "XCLoomDevOverlay",
    "XCLoomDevice",
    "XCLoomEdgeTunnel",
    "XCLoomFeelProbe",
    "XCLoomVirtualPeripherals",
    "XCLoomReproShim",
    "XCLoomBranchRuntime",
    "XCLoomRuntime",
    "XCLoomSqliteTrace",
];

/// Returns `true` when `path_or_name` references any XCLoom development-only dylib or framework
/// (case-insensitive substring match against [`XCLOOM_252_FORBIDDEN_DYLIB_MARKERS`]).
pub fn is_forbidden_252_dylib_name(path_or_name: &str) -> bool {
    let low = path_or_name.to_ascii_lowercase();
    XCLOOM_252_FORBIDDEN_DYLIB_MARKERS
        .iter()
        .any(|marker| low.contains(&marker.to_ascii_lowercase()))
}

const XCLOOM_AGENT_PROPRIETARY_MARKERS: [&str; 30] = [
    "XCLoomDeviceAppHotAgent",
    "XCLoomHotAgent",
    "XCLoomHotKernel",
    "XCLoomDevOverlay",
    "XCLoomHotPatchChainStore",
    "xcloom_dev_overlay_autostart",
    "XCLoomEdgeTunnelClient",
    "xcloom-e2ee-v1",
    "_xcloom_last_rebound",
    "xcloom_last_rebound_swift_count",
    "xcloom_hot_agent_start_on_port",
    "XCLoomFeelProbe",
    "XCLoomVirtualPeripherals",
    "XCLoomReproShim",
    "XCLoomBranchRuntime",
    "XCLoomSqliteTrace",
    "xcloom_feel_",
    "xcloom_vp_",
    "xcloom_repro_",
    "xcloom_branch_",
    "xcloom_sqlite_trace_",
    "XCLOOM_FEEL_REPORT_PATH",
    "XCLOOM_FEEL_DISABLE",
    "XCLOOM_VP_CONFIG_PATH",
    "XCLOOM_VP_DIR",
    "XCLOOM_VIRTUAL_EPOCH_MS",
    "XCLOOM_VIRTUAL_CLOCK_FROZEN",
    "XCLOOM_KEYCHAIN_SHADOW_PATH",
    "XCLOOM_BRANCH_REVERSIBLE",
    "XCLOOM_ACTIVE_SANDBOX_DIR",
];

const XCLOOM_AGENT_CORROBORATING_MARKERS: [&str; 1] = ["reload_dylib"];

fn scan_section_bytes_for_252(
    bytes: &[u8],
    location: &str,
    hits: &mut Vec<(&'static str, String)>,
) {
    for marker in XCLOOM_AGENT_PROPRIETARY_MARKERS
        .iter()
        .chain(XCLOOM_AGENT_CORROBORATING_MARKERS.iter())
    {
        if contains_subslice(bytes, marker.as_bytes()) {
            hits.push((marker, location.to_string()));
        }
    }
}

fn is_swift_dynamic_replacement_symbol(sym: &str) -> bool {
    let has_swift_prefix = sym.starts_with("_$s")
        || sym.starts_with("$s")
        || sym.starts_with("_$S")
        || sym.starts_with("$S");
    has_swift_prefix && (sym.ends_with("TX") || sym.ends_with("Tx"))
}

fn scan_single_macho_252(slice: &[u8], out: &mut Vec<AppStore252Finding>) -> Result<()> {
    if slice.len() < 28 {
        bail!("file too small to be Mach-O ({} bytes)", slice.len());
    }
    let raw_be = u32::from_be_bytes(slice[0..4].try_into().unwrap());
    let (is_64, be) = match raw_be {
        MH_MAGIC_64 => (true, true),
        MH_CIGAM_64 => (true, false),
        MH_MAGIC => (false, true),
        MH_CIGAM => (false, false),
        _ => bail!("unrecognized Mach-O magic {raw_be:#x}"),
    };
    let hdr_size = if is_64 { 32usize } else { 28usize };
    if slice.len() < hdr_size {
        bail!("truncated Mach-O header");
    }

    let cputype = read_u32(slice, 4, be)?;
    let cpusubtype = read_u32(slice, 8, be)?;
    let ncmds = read_u32(slice, 16, be)? as usize;
    let sizeofcmds = read_u32(slice, 20, be)? as usize;
    let cmds_end = hdr_size
        .checked_add(sizeofcmds)
        .ok_or_else(|| anyhow::anyhow!("Mach-O sizeofcmds overflow"))?;
    if cmds_end > slice.len() {
        bail!(
            "Mach-O sizeofcmds ({sizeofcmds}) exceeds slice length ({})",
            slice.len()
        );
    }
    let arch = arch_name(cputype, cpusubtype);

    let mut sections: Vec<(String, String)> = Vec::new();
    let mut symtabs: Vec<(usize, usize, usize, usize)> = Vec::new();
    let mut section_hits: Vec<(&'static str, String)> = Vec::new();
    let mut saw_agent_structure = false;

    let mut off = hdr_size;
    for _ in 0..ncmds {
        if off + 8 > cmds_end {
            bail!("truncated Mach-O load command at {off}");
        }
        let cmd = read_u32(slice, off, be)?;
        let cmdsize = read_u32(slice, off + 4, be)? as usize;
        let cmd_end = off
            .checked_add(cmdsize)
            .ok_or_else(|| anyhow::anyhow!("Mach-O cmdsize overflow"))?;
        if cmdsize < 8 || cmd_end > cmds_end {
            bail!("invalid Mach-O cmdsize {cmdsize} at {off}");
        }

        match cmd {
            LC_LOAD_DYLIB | LC_LOAD_WEAK_DYLIB | LC_REEXPORT_DYLIB | LC_LAZY_LOAD_DYLIB
            | LC_LOAD_UPWARD_DYLIB => {
                if cmdsize < 12 {
                    bail!("truncated dylib load command ({cmdsize} bytes) at {off}");
                }
                let name_off = read_u32(slice, off + 8, be)? as usize;
                if name_off < 12 || name_off >= cmdsize {
                    bail!("invalid dylib name offset {name_off} in cmdsize {cmdsize}");
                }
                let dylib_path = cstr_nul_trimmed(&slice[off + name_off..cmd_end]);
                if is_forbidden_252_dylib_name(&dylib_path) {
                    saw_agent_structure = true;
                    push_unique_252_finding(
                        out,
                        AppStore252Finding {
                            kind: "dylib_load".to_string(),
                            detail: format!(
                                "[{arch}] {} references XCLoom development-time runtime/probe library '{dylib_path}'",
                                dylib_cmd_label(cmd)
                            ),
                        },
                    );
                }
            }
            LC_SEGMENT_64 | LC_SEGMENT => {
                let seg_hdr = if cmd == LC_SEGMENT_64 {
                    72usize
                } else {
                    56usize
                };
                let sect_sz = if cmd == LC_SEGMENT_64 {
                    80usize
                } else {
                    68usize
                };
                if cmdsize < seg_hdr {
                    bail!("truncated segment command ({cmdsize} < {seg_hdr}) at {off}");
                }
                let segname = cstr_nul_trimmed(&slice[off + 8..off + 24]);
                let (fileoff, filesize, nsects) = if cmd == LC_SEGMENT_64 {
                    (
                        read_u64(slice, off + 40, be)?,
                        read_u64(slice, off + 48, be)?,
                        read_u32(slice, off + 64, be)? as usize,
                    )
                } else {
                    (
                        read_u32(slice, off + 32, be)? as u64,
                        read_u32(slice, off + 36, be)? as u64,
                        read_u32(slice, off + 48, be)? as usize,
                    )
                };
                let needed_cmd = nsects
                    .checked_mul(sect_sz)
                    .and_then(|v| v.checked_add(seg_hdr))
                    .ok_or_else(|| anyhow::anyhow!("Mach-O nsects overflow"))?;
                if needed_cmd > cmdsize {
                    bail!("segment nsects ({nsects}) exceeds cmdsize ({cmdsize})");
                }

                if nsects == 0
                    && filesize > 0
                    && (segname == "__TEXT" || segname.starts_with("__DATA"))
                {
                    let f_off = usize::try_from(fileoff)
                        .map_err(|_| anyhow::anyhow!("segment fileoff overflow"))?;
                    let f_sz = usize::try_from(filesize)
                        .map_err(|_| anyhow::anyhow!("segment filesize overflow"))?;
                    let seg_end = f_off
                        .checked_add(f_sz)
                        .ok_or_else(|| anyhow::anyhow!("segment range overflow"))?;
                    if seg_end > slice.len() {
                        bail!("segment '{segname}' range {f_off}..{seg_end} out of bounds");
                    }
                    let scan_start = if segname == "__TEXT" && f_off < cmds_end {
                        cmds_end.min(seg_end)
                    } else {
                        f_off
                    };
                    if scan_start < seg_end {
                        scan_section_bytes_for_252(
                            &slice[scan_start..seg_end],
                            &segname,
                            &mut section_hits,
                        );
                    }
                }

                for i in 0..nsects {
                    let sp = off + seg_hdr + i * sect_sz;
                    let sectname = cstr_nul_trimmed(&slice[sp..sp + 16]);
                    let s_seg_raw = cstr_nul_trimmed(&slice[sp + 16..sp + 32]);
                    let effective_seg = if s_seg_raw.is_empty() {
                        segname.clone()
                    } else {
                        s_seg_raw
                    };
                    let (s_size, s_offset, s_flags) = if cmd == LC_SEGMENT_64 {
                        (
                            read_u64(slice, sp + 40, be)?,
                            read_u32(slice, sp + 48, be)? as u64,
                            read_u32(slice, sp + 64, be)?,
                        )
                    } else {
                        (
                            read_u32(slice, sp + 36, be)? as u64,
                            read_u32(slice, sp + 40, be)? as u64,
                            read_u32(slice, sp + 56, be)?,
                        )
                    };

                    sections.push((effective_seg.clone(), sectname.clone()));

                    let sect_type = s_flags & 0xff;
                    let is_zerofill = matches!(sect_type, 0x01 | 0x0c | 0x12);
                    if !is_zerofill && s_size > 0 {
                        let so = usize::try_from(s_offset)
                            .map_err(|_| anyhow::anyhow!("section offset overflow"))?;
                        let sz = usize::try_from(s_size)
                            .map_err(|_| anyhow::anyhow!("section size overflow"))?;
                        let se = so
                            .checked_add(sz)
                            .ok_or_else(|| anyhow::anyhow!("section range overflow"))?;
                        if se > slice.len() {
                            bail!(
                                "section '{effective_seg},{sectname}' range {so}..{se} exceeds slice length {}",
                                slice.len()
                            );
                        }
                        if effective_seg == "__TEXT" && sectname.starts_with("__swift5_replac") {
                            push_unique_252_finding(
                                out,
                                AppStore252Finding {
                                    kind: "swift_dynamic_replacement_section".to_string(),
                                    detail: format!(
                                        "[{arch}] non-empty {effective_seg},{sectname} ({sz} bytes) holds Swift @_dynamicReplacement records; XCLoom hot-reload patches produce this section, and so does any library that uses @_dynamicReplacement (the scanner cannot tell them apart)"
                                    ),
                                },
                            );
                        }
                        let should_scan = (effective_seg == "__TEXT"
                            && matches!(
                                sectname.as_str(),
                                "__cstring"
                                    | "__objc_classname"
                                    | "__const"
                                    | "__ustring"
                                    | "__swift5_reflstr"
                            ))
                            || effective_seg.starts_with("__DATA");
                        if should_scan {
                            let loc = format!("{effective_seg},{sectname}");
                            scan_section_bytes_for_252(&slice[so..se], &loc, &mut section_hits);
                        }
                    }
                }
            }
            LC_SYMTAB => {
                if cmdsize < 24 {
                    bail!("truncated LC_SYMTAB ({cmdsize} < 24) at {off}");
                }
                let symoff = read_u32(slice, off + 8, be)? as usize;
                let nsyms = read_u32(slice, off + 12, be)? as usize;
                let stroff = read_u32(slice, off + 16, be)? as usize;
                let strsize = read_u32(slice, off + 20, be)? as usize;
                symtabs.push((symoff, nsyms, stroff, strsize));
            }
            _ => {}
        }

        off = cmd_end;
    }

    let nlist_size = if is_64 { 16usize } else { 12usize };
    const HOT_SYM_NEEDLES: [&str; 19] = [
        "xcloom_hot_rebind",
        "xcloom_hot_agent",
        "XCLoomHotPatch_",
        "XCLoomDeviceAppHotAgent",
        "XCLoomHotAgent",
        "XCLoomEdgeTunnelClient",
        "xcloom-e2ee-v1",
        "_xcloom_last_rebound",
        "xcloom_feel_",
        "xcloom_vp_",
        "xcloom_repro_",
        "xcloom_branch_",
        "xcloom_sqlite_trace_",
        "xcloom_register_teardown_hook",
        "XCLoomFeelProbe",
        "XCLoomVirtualPeripherals",
        "XCLoomReproShim",
        "XCLoomBranchRuntime",
        "XCLoomSqliteTrace",
    ];

    for (symoff, nsyms, stroff, strsize) in symtabs {
        if nsyms == 0 {
            continue;
        }
        let sym_end = nsyms
            .checked_mul(nlist_size)
            .and_then(|v| symoff.checked_add(v))
            .ok_or_else(|| anyhow::anyhow!("LC_SYMTAB symtab range overflow"))?;
        let str_end = stroff
            .checked_add(strsize)
            .ok_or_else(|| anyhow::anyhow!("LC_SYMTAB strtab range overflow"))?;
        if sym_end > slice.len() {
            bail!(
                "LC_SYMTAB symbol table {symoff}..{sym_end} exceeds slice length {}",
                slice.len()
            );
        }
        if str_end > slice.len() {
            bail!(
                "LC_SYMTAB string table {stroff}..{str_end} exceeds slice length {}",
                slice.len()
            );
        }
        let strtab = &slice[stroff..str_end];

        for i in 0..nsyms {
            let p = symoff + i * nlist_size;
            let n_strx = read_u32(slice, p, be)? as usize;
            let n_type = slice[p + 4];
            let n_sect = slice[p + 5];
            if (n_type & 0xe0) != 0 {
                continue;
            }
            if n_strx == 0 && strtab.is_empty() {
                continue;
            }
            if n_strx >= strtab.len() {
                bail!(
                    "LC_SYMTAB n_strx {n_strx} out of bounds for strsize {}",
                    strtab.len()
                );
            }
            let sym = cstr_nul_trimmed(&strtab[n_strx..]);
            if sym.is_empty() {
                continue;
            }

            if HOT_SYM_NEEDLES.iter().any(|needle| sym.contains(needle)) {
                saw_agent_structure = true;
                push_unique_252_finding(
                    out,
                    AppStore252Finding {
                        kind: "symtab_hot_symbol".to_string(),
                        detail: format!(
                            "[{arch}] LC_SYMTAB contains XCLoom development-time runtime/probe symbol '{sym}'"
                        ),
                    },
                );
            }

            if is_swift_dynamic_replacement_symbol(&sym)
                && (n_type & 0x0e) == 0x0e
                && n_sect >= 1
                && (n_sect as usize) <= sections.len()
            {
                let (ref seg, ref sect) = sections[(n_sect as usize) - 1];
                if seg.starts_with("__DATA") {
                    push_unique_252_finding(
                        out,
                        AppStore252Finding {
                            kind: SWIFT_DYNAMIC_REPLACEMENT_KIND.to_string(),
                            detail: format!(
                                "[{arch}] Swift dynamic-replacement chain entry '{sym}' in {seg},{sect}; emitted for every function under -enable-implicit-dynamic (XCLoom hot-reload builds) and also for explicitly `dynamic` Swift declarations (the scanner cannot tell them apart)"
                            ),
                        },
                    );
                }
            }
        }
    }

    let has_proprietary_marker = section_hits
        .iter()
        .any(|(m, _)| XCLOOM_AGENT_PROPRIETARY_MARKERS.contains(m));
    if has_proprietary_marker || saw_agent_structure {
        for (marker, location) in section_hits {
            push_unique_252_finding(
                out,
                AppStore252Finding {
                    kind: "section_marker".to_string(),
                    detail: format!(
                        "[{arch}] {location} contains dev-only XCLoom runtime marker '{marker}'"
                    ),
                },
            );
        }
    }

    Ok(())
}

/// Inspect ALL slices (`Thin` 32/64-bit, `FAT_MAGIC`, `FAT_MAGIC_64`) of an in-memory Mach-O buffer
/// for Guideline 2.5.2 XCLoom-residue markers (agent strings/symbols, Swift dynamic replacement).
pub fn scan_macho_appstore_252_markers(buf: &[u8]) -> Result<Vec<AppStore252Finding>> {
    if buf.len() < 8 {
        bail!("Mach-O buffer too short ({} bytes)", buf.len());
    }
    let raw_be = u32::from_be_bytes(buf[0..4].try_into().unwrap());
    let mut findings = Vec::new();

    match raw_be {
        FAT_MAGIC | FAT_CIGAM => {
            let be = raw_be == FAT_MAGIC;
            let nfat = read_u32(buf, 4, be)? as usize;
            if nfat == 0 || nfat > 64 {
                bail!("unreasonable fat nfat_arch {nfat}");
            }
            let mut pos = 8usize;
            for _ in 0..nfat {
                let offset = read_u32(buf, pos + 8, be)? as usize;
                let size = read_u32(buf, pos + 12, be)? as usize;
                let end = offset
                    .checked_add(size)
                    .ok_or_else(|| anyhow::anyhow!("fat_arch slice range overflow"))?;
                let slice = buf
                    .get(offset..end)
                    .ok_or_else(|| anyhow::anyhow!("fat_arch slice out of bounds"))?;
                scan_single_macho_252(slice, &mut findings)?;
                pos += 20;
            }
        }
        FAT_MAGIC_64 | FAT_CIGAM_64 => {
            let be = raw_be == FAT_MAGIC_64;
            let nfat = read_u32(buf, 4, be)? as usize;
            if nfat == 0 || nfat > 64 {
                bail!("unreasonable fat64 nfat_arch {nfat}");
            }
            let mut pos = 8usize;
            for _ in 0..nfat {
                let offset_u64 = read_u64(buf, pos + 8, be)?;
                let size_u64 = read_u64(buf, pos + 16, be)?;
                let offset = usize::try_from(offset_u64)
                    .map_err(|_| anyhow::anyhow!("fat_arch_64 offset overflow"))?;
                let size = usize::try_from(size_u64)
                    .map_err(|_| anyhow::anyhow!("fat_arch_64 size overflow"))?;
                let end = offset
                    .checked_add(size)
                    .ok_or_else(|| anyhow::anyhow!("fat_arch_64 slice range overflow"))?;
                let slice = buf
                    .get(offset..end)
                    .ok_or_else(|| anyhow::anyhow!("fat_arch_64 slice out of bounds"))?;
                scan_single_macho_252(slice, &mut findings)?;
                pos += 32;
            }
        }
        _ => {
            scan_single_macho_252(buf, &mut findings)?;
        }
    }

    Ok(findings)
}

/// Inspect a Mach-O executable/dylib file (or `.dSYM` bundle directory) on disk across all slices
/// for Guideline 2.5.2 XCLoom-residue markers (agent strings/symbols, Swift dynamic replacement).
pub fn scan_macho_file_appstore_252_markers(path: &Path) -> Result<Vec<AppStore252Finding>> {
    if path.is_dir() {
        let dwarf_dir = path.join("Contents").join("Resources").join("DWARF");
        if !dwarf_dir.is_dir() {
            bail!(
                "Mach-O path is a directory without Contents/Resources/DWARF: {}",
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
                let bytes = fs::read(&p)
                    .with_context(|| format!("reading Mach-O DWARF slice {}", p.display()))?;
                for finding in scan_macho_appstore_252_markers(&bytes)? {
                    push_unique_252_finding(&mut all, finding);
                }
            }
        }
        return Ok(all);
    }

    let bytes =
        fs::read(path).with_context(|| format!("reading Mach-O binary {}", path.display()))?;
    scan_macho_appstore_252_markers(&bytes)
}
