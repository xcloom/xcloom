use super::itms_rules::symlink_target_escapes_root;
use super::signing_checks::{is_upload_impossible_issue, verify_macho_entitlements_blobs_strict};
use super::{
    preflight_artifact, push_unique_preflight_issue, resolve_app_bundles_for_preflight,
    PreflightIssue, PreflightReport, MAX_252_WALK_DEPTH, MAX_252_WALK_VISITED, SCOPE_252,
};
use anyhow::{bail, Context, Result};
use std::collections::VecDeque;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use xcloom_core::macho::{
    extract_macho_superblob_metadata, is_forbidden_252_dylib_name, is_macho_or_fat_file,
    scan_macho_file_appstore_252_markers, SWIFT_DYNAMIC_REPLACEMENT_KIND,
};
use xcloom_core::plist_ext::{extract_cms_plist, read_plist_preserving_format};
use xcloom_sign::is_static_ar_archive_file;

const LC_SEGMENT: u32 = 0x01;
const LC_SYMTAB: u32 = 0x02;
const LC_SEGMENT_64: u32 = 0x19;

fn is_forbidden_252_plist_key(key: &str) -> bool {
    matches!(
        key,
        "XCLoomTunnelEndpoint"
            | "XCLOOM_TUNNEL_URL"
            | "XCLOOM_ROOM_ID"
            | "XCLOOM_ROOM_TOKEN"
            | "XCLOOM_HOST_PUBKEY"
            | "XCLOOM_PAIR_SECRET"
            | "XCLOOM_HOT_PORT"
            | "XCLoomHotAgent"
            | "XCLoomEdgeTunnelClient"
            | "XCLOOM_FEEL_REPORT_PATH"
            | "XCLOOM_VP_CONFIG_PATH"
            | "XCLOOM_VP_DIR"
            | "XCLOOM_VIRTUAL_EPOCH_MS"
            | "XCLOOM_VIRTUAL_CLOCK_FROZEN"
            | "XCLOOM_BRANCH_REVERSIBLE"
            | "XCLOOM_KEYCHAIN_SHADOW_PATH"
    ) || key.starts_with("XCLoomTunnel")
        || key.starts_with("XCLoomRoom")
        || key.starts_with("XCLoomHot")
        || key.starts_with("XCLoomEdgeTunnel")
        || key.starts_with("XCLOOM_TUNNEL")
        || key.starts_with("XCLOOM_ROOM")
        || key.starts_with("XCLOOM_HOT")
        || key.starts_with("XCLOOM_EDGE")
        || key.starts_with("XCLOOM_FEEL_")
        || key.starts_with("XCLOOM_VP_")
        || key.starts_with("XCLOOM_VIRTUAL_")
        || key.starts_with("XCLOOM_BRANCH_")
}

fn scan_plist_value_for_252_keys(
    val: &plist::Value,
    rel_plist: &str,
    out: &mut Vec<PreflightIssue>,
) {
    match val {
        plist::Value::Dictionary(dict) => {
            for (k, v) in dict {
                if is_forbidden_252_plist_key(k) {
                    push_unique_preflight_issue(
                        out,
                        PreflightIssue {
                            code: "XCLOOM-252-PLIST".into(),
                            severity: "error".into(),
                            message: format!(
                                "'{rel_plist}' contains XCLoom development-time hot-reload/tunnel configuration key '{k}'"
                            ),
                        },
                    );
                }
                scan_plist_value_for_252_keys(v, rel_plist, out);
            }
        }
        plist::Value::Array(arr) => {
            for item in arr {
                scan_plist_value_for_252_keys(item, rel_plist, out);
            }
        }
        _ => {}
    }
}

fn dict_has_get_task_allow(d: &plist::Dictionary) -> bool {
    d.get("get-task-allow")
        .or_else(|| d.get("com.apple.security.get-task-allow"))
        .and_then(|v| v.as_boolean())
        .unwrap_or(false)
}

/// What a property list found during the 2.5.2 walk is used for.
enum Plist252Role {
    /// `Info.plist`: the system reads it as a dictionary; a non-dictionary root is malformed.
    InfoPlist,
    /// `.entitlements` / `.xcent`: must be a dictionary and must not enable `get-task-allow`.
    Entitlements,
    /// Any other `.plist` resource: any root type is legal (arrays, scalars) and an empty file is
    /// just an empty resource. Forbidden keys are still searched recursively.
    Resource,
}

fn plist_role_for_252(fname: &str, ext: &str) -> Plist252Role {
    if fname == "Info.plist" {
        Plist252Role::InfoPlist
    } else if matches!(ext, "entitlements" | "xcent") {
        Plist252Role::Entitlements
    } else {
        Plist252Role::Resource
    }
}

fn scan_bundle_plist_file_for_252(
    path: &Path,
    rel: &str,
    role: &Plist252Role,
    file_len: u64,
    issues: &mut Vec<PreflightIssue>,
) {
    if matches!(role, Plist252Role::Resource) && file_len == 0 {
        return;
    }
    let (code, what) = match role {
        Plist252Role::Entitlements => ("XCLOOM-252-ENT", "entitlements file"),
        _ => ("XCLOOM-252-PLIST", "plist"),
    };
    let parsed = fs::read(path).map_err(anyhow::Error::from).and_then(|raw| {
        // Content that opens with `<` is an XML plist attempt and is parsed strictly as XML, so
        // garbage such as `<<<oops` cannot slip through the lenient OpenStep/ASCII auto-detection.
        let body = raw.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&raw);
        let first = body.iter().find(|b| !b.is_ascii_whitespace());
        let v = if !raw.starts_with(b"bplist") && first == Some(&b'<') {
            plist::Value::from_reader_xml(std::io::Cursor::new(&raw))?
        } else {
            plist::Value::from_reader(std::io::Cursor::new(&raw))?
        };
        Ok(v)
    });
    let value = match parsed {
        Ok(v) => v,
        Err(e) => {
            push_unique_preflight_issue(
                issues,
                PreflightIssue {
                    code: code.into(),
                    severity: "error".into(),
                    message: format!("malformed {what} '{rel}' failed App Store 2.5.2 scan: {e}"),
                },
            );
            return;
        }
    };
    if !matches!(role, Plist252Role::Resource) {
        let Some(dict) = value.as_dictionary() else {
            push_unique_preflight_issue(
                issues,
                PreflightIssue {
                    code: code.into(),
                    severity: "error".into(),
                    message: format!(
                        "malformed {what} '{rel}' failed App Store 2.5.2 scan: root is not a dictionary"
                    ),
                },
            );
            return;
        };
        if matches!(role, Plist252Role::Entitlements) && dict_has_get_task_allow(dict) {
            push_unique_preflight_issue(
                issues,
                PreflightIssue {
                    code: "XCLOOM-252-ENT".into(),
                    severity: "error".into(),
                    message: format!(
                        "entitlements file '{rel}' enables forbidden `get-task-allow = true`"
                    ),
                },
            );
        }
    }
    scan_plist_value_for_252_keys(&value, rel, issues);
}

/// Distinguish a genuine JVM `.class` (`0xCAFEBABE <minor> <major:45..=80> <cp_count>=1 <valid_cp_tag>`)
/// from a Universal 32-bit `FAT_MAGIC` Mach-O (including truncated or malformed multi-slice FAT files,
/// where `hdr[8..12]` is `cputype` so `hdr[10] == 0x00` on 64-bit slices or `cp_count == 0` on 32-bit slices).
fn looks_like_java_class_header(hdr: &[u8]) -> bool {
    if hdr.len() < 11 {
        return false;
    }
    if &hdr[0..4] != b"\xCA\xFE\xBA\xBE" {
        return false;
    }
    let minor = u16::from_be_bytes([hdr[4], hdr[5]]);
    let major = u16::from_be_bytes([hdr[6], hdr[7]]);
    let cp_count = u16::from_be_bytes([hdr[8], hdr[9]]);
    let first_cp_tag = hdr[10];
    (minor == 0 || minor == 0xFFFF)
        && (45..=80).contains(&major)
        && cp_count >= 1
        && matches!(
            first_cp_tag,
            1 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | 15 | 16 | 17 | 18 | 19 | 20
        )
}

/// Return `Ok(true)` if `path` is either a valid Thin/FAT Mach-O OR begins with Mach-O / non-Java FAT
/// magic bytes (so truncated or malformed Mach-O/FAT binaries never evade `2.5.2` inspection!).
fn is_macho_candidate_for_252_scan(path: &Path, force_macho: bool) -> Result<bool> {
    if force_macho {
        return Ok(true);
    }
    if is_static_ar_archive_file(path) {
        return Ok(false);
    }
    if is_macho_or_fat_file(path) {
        return Ok(true);
    }
    let mut f = fs::File::open(path)?;
    let mut hdr = [0u8; 16];
    let n = f.read(&mut hdr)?;
    if n < 4 {
        return Ok(false);
    }
    let magic_be = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    match magic_be {
        0xFEED_FACE | 0xCEFA_EDFE | 0xFEED_FACF | 0xCFFA_EDFE | 0xBEBA_FECA | 0xCAFE_BABF
        | 0xBFBA_FECA => Ok(true),
        0xCAFE_BABE => Ok(!looks_like_java_class_header(&hdr[..n])),
        _ => Ok(false),
    }
}

fn cstr_nul_trimmed(buf: &[u8]) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

fn read_u32_endian(slice: &[u8], off: usize, be: bool) -> Result<u32> {
    let arr: [u8; 4] = slice
        .get(off..off + 4)
        .ok_or_else(|| anyhow::anyhow!("Mach-O u32 read out of bounds at {off}"))?
        .try_into()
        .unwrap();
    Ok(if be {
        u32::from_be_bytes(arr)
    } else {
        u32::from_le_bytes(arr)
    })
}

fn read_u64_endian(slice: &[u8], off: usize, be: bool) -> Result<u64> {
    let arr: [u8; 8] = slice
        .get(off..off + 8)
        .ok_or_else(|| anyhow::anyhow!("Mach-O u64 read out of bounds at {off}"))?
        .try_into()
        .unwrap();
    Ok(if be {
        u64::from_be_bytes(arr)
    } else {
        u64::from_le_bytes(arr)
    })
}

fn is_coverage_instrumentation_symbol(sym: &str) -> bool {
    sym.starts_with("___sanitizer_cov")
        || sym.starts_with("__sanitizer_cov")
        || sym.starts_with("___llvm_prf_")
        || sym.starts_with("__llvm_prf_")
        || sym.starts_with("_xcloom_sancov_")
        || sym.starts_with("xcloom_sancov_")
}

fn is_coverage_instrumentation_section(sectname: &str) -> bool {
    sectname.starts_with("__sancov_")
        || sectname.starts_with("__llvm_prf_")
        || sectname.starts_with("__llvm_cov")
        || sectname == "__xcloom_scov"
        || sectname == "__xcloom_sancov"
}

fn scan_single_macho_coverage_markers(slice: &[u8], out: &mut Vec<String>) -> Result<()> {
    if slice.len() < 28 {
        bail!("Mach-O slice shorter than 28 bytes ({} bytes)", slice.len());
    }
    let raw_be = u32::from_be_bytes(slice[0..4].try_into().unwrap());
    let (is_64, be) = match raw_be {
        0xFEED_FACF => (true, true),
        0xCFFA_EDFE => (true, false),
        0xFEED_FACE => (false, true),
        0xCEFA_EDFE => (false, false),
        other => bail!("unrecognized Mach-O magic {other:#x}"),
    };
    let hdr_size = if is_64 { 32usize } else { 28usize };
    if slice.len() < hdr_size {
        bail!("truncated Mach-O header");
    }
    let ncmds = read_u32_endian(slice, 16, be)? as usize;
    let sizeofcmds = read_u32_endian(slice, 20, be)? as usize;
    let cmds_end = hdr_size
        .checked_add(sizeofcmds)
        .ok_or_else(|| anyhow::anyhow!("Mach-O sizeofcmds overflow"))?;
    if cmds_end > slice.len() {
        bail!("Mach-O sizeofcmds ({sizeofcmds}) exceeds slice length");
    }

    let nlist_size = if is_64 { 16usize } else { 12usize };
    let mut off = hdr_size;
    for _ in 0..ncmds {
        if off + 8 > cmds_end {
            bail!("truncated load command at {off}");
        }
        let cmd = read_u32_endian(slice, off, be)?;
        let cmdsize = read_u32_endian(slice, off + 4, be)? as usize;
        let cmd_end = off
            .checked_add(cmdsize)
            .ok_or_else(|| anyhow::anyhow!("Mach-O cmdsize overflow"))?;
        if cmdsize < 8 || cmd_end > cmds_end {
            bail!("invalid Mach-O cmdsize {cmdsize} at {off}");
        }

        match cmd {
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
                    bail!("truncated segment command ({cmdsize} < {seg_hdr})");
                }
                let segname = cstr_nul_trimmed(&slice[off + 8..off + 24]);
                let nsects = if cmd == LC_SEGMENT_64 {
                    read_u32_endian(slice, off + 64, be)? as usize
                } else {
                    read_u32_endian(slice, off + 48, be)? as usize
                };
                let needed_cmd = nsects
                    .checked_mul(sect_sz)
                    .and_then(|v| v.checked_add(seg_hdr))
                    .ok_or_else(|| anyhow::anyhow!("Mach-O nsects overflow"))?;
                if needed_cmd > cmdsize {
                    bail!("segment nsects ({nsects}) exceeds cmdsize ({cmdsize})");
                }
                for i in 0..nsects {
                    let sp = off + seg_hdr + i * sect_sz;
                    let sectname = cstr_nul_trimmed(&slice[sp..sp + 16]);
                    let s_seg_raw = cstr_nul_trimmed(&slice[sp + 16..sp + 32]);
                    let eff_seg = if s_seg_raw.is_empty() {
                        segname.as_str()
                    } else {
                        s_seg_raw.as_str()
                    };
                    if is_coverage_instrumentation_section(&sectname) {
                        let detail = format!(
                            "Mach-O section '{eff_seg},{sectname}' contains compiler coverage/profiling instrumentation"
                        );
                        if !out.contains(&detail) {
                            out.push(detail);
                        }
                    }
                }
            }
            LC_SYMTAB => {
                if cmdsize < 24 {
                    bail!("truncated LC_SYMTAB ({cmdsize} < 24)");
                }
                let symoff = read_u32_endian(slice, off + 8, be)? as usize;
                let nsyms = read_u32_endian(slice, off + 12, be)? as usize;
                let stroff = read_u32_endian(slice, off + 16, be)? as usize;
                let strsize = read_u32_endian(slice, off + 20, be)? as usize;
                if nsyms > 0 {
                    let sym_end = nsyms
                        .checked_mul(nlist_size)
                        .and_then(|v| symoff.checked_add(v))
                        .ok_or_else(|| anyhow::anyhow!("LC_SYMTAB symtab overflow"))?;
                    let str_end = stroff
                        .checked_add(strsize)
                        .ok_or_else(|| anyhow::anyhow!("LC_SYMTAB strtab overflow"))?;
                    if sym_end > slice.len() || str_end > slice.len() {
                        bail!("LC_SYMTAB out of bounds");
                    }
                    let strtab = &slice[stroff..str_end];
                    for i in 0..nsyms {
                        let p = symoff + i * nlist_size;
                        let n_type = slice[p + 4];
                        if (n_type & 0xe0) != 0 {
                            continue;
                        }
                        let n_strx = read_u32_endian(slice, p, be)? as usize;
                        if n_strx == 0 && strtab.is_empty() {
                            continue;
                        }
                        if n_strx >= strtab.len() {
                            bail!("LC_SYMTAB n_strx out of bounds");
                        }
                        let sym = cstr_nul_trimmed(&strtab[n_strx..]);
                        if is_coverage_instrumentation_symbol(&sym) {
                            let detail = format!(
                                "LC_SYMTAB references compiler coverage/profiling instrumentation symbol '{sym}'"
                            );
                            if !out.contains(&detail) {
                                out.push(detail);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        off = cmd_end;
    }
    Ok(())
}

fn scan_macho_bytes_coverage_markers(buf: &[u8]) -> Result<Vec<String>> {
    if buf.len() < 8 {
        bail!("Mach-O buffer too short ({} bytes)", buf.len());
    }
    let raw_be = u32::from_be_bytes(buf[0..4].try_into().unwrap());
    let mut findings = Vec::new();
    match raw_be {
        0xCAFE_BABE | 0xBEBA_FECA => {
            let be = raw_be == 0xCAFE_BABE;
            let nfat = read_u32_endian(buf, 4, be)? as usize;
            if nfat == 0 || nfat > 64 {
                bail!("unreasonable fat nfat_arch {nfat}");
            }
            let mut pos = 8usize;
            for _ in 0..nfat {
                let offset = read_u32_endian(buf, pos + 8, be)? as usize;
                let size = read_u32_endian(buf, pos + 12, be)? as usize;
                let end = offset
                    .checked_add(size)
                    .ok_or_else(|| anyhow::anyhow!("fat_arch slice range overflow"))?;
                let slice = buf
                    .get(offset..end)
                    .ok_or_else(|| anyhow::anyhow!("fat_arch slice out of bounds"))?;
                scan_single_macho_coverage_markers(slice, &mut findings)?;
                pos += 20;
            }
        }
        0xCAFE_BABF | 0xBFBA_FECA => {
            let be = raw_be == 0xCAFE_BABF;
            let nfat = read_u32_endian(buf, 4, be)? as usize;
            if nfat == 0 || nfat > 64 {
                bail!("unreasonable fat64 nfat_arch {nfat}");
            }
            let mut pos = 8usize;
            for _ in 0..nfat {
                let offset = usize::try_from(read_u64_endian(buf, pos + 8, be)?)
                    .map_err(|_| anyhow::anyhow!("fat_arch_64 offset overflow"))?;
                let size = usize::try_from(read_u64_endian(buf, pos + 16, be)?)
                    .map_err(|_| anyhow::anyhow!("fat_arch_64 size overflow"))?;
                let end = offset
                    .checked_add(size)
                    .ok_or_else(|| anyhow::anyhow!("fat_arch_64 slice range overflow"))?;
                let slice = buf
                    .get(offset..end)
                    .ok_or_else(|| anyhow::anyhow!("fat_arch_64 slice out of bounds"))?;
                scan_single_macho_coverage_markers(slice, &mut findings)?;
                pos += 32;
            }
        }
        _ => {
            scan_single_macho_coverage_markers(buf, &mut findings)?;
        }
    }
    Ok(findings)
}

/// Inspect all slices of a Mach-O binary (or `.dSYM` bundle) for SanitizerCoverage (`___sanitizer_cov*`)
/// or LLVM profile/coverage (`___llvm_prf_*`) instrumentation symbols and sections (`XCLOOM-252-COV`).
pub fn scan_macho_coverage_instrumentation_symbols(path: &Path) -> Result<Vec<String>> {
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
            let p = entry?.path();
            if p.is_file() {
                let bytes = fs::read(&p)
                    .with_context(|| format!("reading Mach-O DWARF slice {}", p.display()))?;
                for detail in scan_macho_bytes_coverage_markers(&bytes)? {
                    if !all.contains(&detail) {
                        all.push(detail);
                    }
                }
            }
        }
        return Ok(all);
    }
    let bytes =
        fs::read(path).with_context(|| format!("reading Mach-O binary {}", path.display()))?;
    scan_macho_bytes_coverage_markers(&bytes)
}

fn inspect_bundle_252_entitlements_and_profiles_strict(
    bundle_dir: &Path,
    bundle_label: &str,
    issues: &mut Vec<PreflightIssue>,
) {
    // 1. Check Info.plist exists and is parseable on `.app` / `.appex` / `.xpc` bundles
    let is_macos = bundle_dir.join("Contents").is_dir() && !bundle_dir.join("Info.plist").exists();
    let info_rel = if is_macos {
        "Contents/Info.plist"
    } else {
        "Info.plist"
    };
    let info_path = bundle_dir.join(info_rel);
    match fs::symlink_metadata(&info_path) {
        Ok(sm) if sm.file_type().is_symlink() => {
            push_unique_preflight_issue(
                issues,
                PreflightIssue {
                    code: "XCLOOM-252-SYMLINK".into(),
                    severity: "error".into(),
                    message: format!("bundle '{bundle_label}' contains symlinked '{info_rel}'"),
                },
            );
        }
        Ok(sm) if sm.is_file() => match read_plist_preserving_format(&info_path) {
            Ok((dict, _)) => {
                scan_plist_value_for_252_keys(
                    &plist::Value::Dictionary(dict.clone()),
                    &format!("{bundle_label}/{info_rel}"),
                    issues,
                );
                // Ensure declared CFBundleExecutable exists and is scanned as Mach-O
                if let Some(exec_name) = dict
                    .get("CFBundleExecutable")
                    .and_then(|v| v.as_string())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let exec_cand = if is_macos {
                        bundle_dir.join("Contents").join("MacOS").join(exec_name)
                    } else {
                        bundle_dir.join(exec_name)
                    };
                    let is_framework =
                        bundle_dir.extension().and_then(|s| s.to_str()) == Some("framework");
                    if exec_cand.is_file()
                        && !(is_framework && is_static_ar_archive_file(&exec_cand))
                    {
                        scan_macho_252_fail_closed(
                            &exec_cand,
                            &format!("{bundle_label}/{exec_name}"),
                            true,
                            issues,
                        );
                    }
                }
            }
            Err(e) => {
                push_unique_preflight_issue(
                    issues,
                    PreflightIssue {
                        code: "XCLOOM-252-PLIST".into(),
                        severity: "error".into(),
                        message: format!(
                            "malformed Info.plist in '{bundle_label}/{info_rel}': {e}"
                        ),
                    },
                );
            }
        },
        _ => {}
    }

    // 2. `.xcent` archived-expanded-entitlements
    for rel in [
        "archived-expanded-entitlements.xcent",
        "Contents/Resources/archived-expanded-entitlements.xcent",
    ] {
        let p = bundle_dir.join(rel);
        match fs::symlink_metadata(&p) {
            Ok(sm) if sm.file_type().is_symlink() => {
                push_unique_preflight_issue(
                    issues,
                    PreflightIssue {
                        code: "XCLOOM-252-SYMLINK".into(),
                        severity: "error".into(),
                        message: format!("bundle '{bundle_label}' contains symlinked '{rel}'"),
                    },
                );
            }
            Ok(sm) if sm.is_file() => match read_plist_preserving_format(&p) {
                Ok((d, _)) => {
                    if dict_has_get_task_allow(&d) {
                        push_unique_preflight_issue(
                            issues,
                            PreflightIssue {
                                code: "XCLOOM-252-ENT".into(),
                                severity: "error".into(),
                                message: format!(
                                    "App Store bundle '{bundle_label}' enables forbidden `get-task-allow = true` in '{rel}'"
                                ),
                            },
                        );
                    }
                    scan_plist_value_for_252_keys(
                        &plist::Value::Dictionary(d),
                        &format!("{bundle_label}/{rel}"),
                        issues,
                    );
                }
                Err(e) => {
                    push_unique_preflight_issue(
                        issues,
                        PreflightIssue {
                            code: "XCLOOM-252-ENT".into(),
                            severity: "error".into(),
                            message: format!(
                                "malformed entitlements file '{bundle_label}/{rel}': {e}"
                            ),
                        },
                    );
                }
            },
            _ => {}
        }
    }

    // 3. Embedded provisioning profile
    for prov_rel in [
        "embedded.mobileprovision",
        "Contents/embedded.provisionprofile",
    ] {
        let prov = bundle_dir.join(prov_rel);
        match fs::symlink_metadata(&prov) {
            Ok(sm) if sm.file_type().is_symlink() => {
                push_unique_preflight_issue(
                    issues,
                    PreflightIssue {
                        code: "XCLOOM-252-SYMLINK".into(),
                        severity: "error".into(),
                        message: format!("bundle '{bundle_label}' contains symlinked '{prov_rel}'"),
                    },
                );
            }
            Ok(sm) if sm.is_file() => match fs::read(&prov).and_then(|raw| {
                extract_cms_plist(&raw)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
            }) {
                Ok(cms) => {
                    if let Some(p_ent) = cms.get("Entitlements").and_then(|v| v.as_dictionary()) {
                        if dict_has_get_task_allow(p_ent) {
                            push_unique_preflight_issue(
                                issues,
                                PreflightIssue {
                                    code: "XCLOOM-252-ENT".into(),
                                    severity: "error".into(),
                                    message: format!(
                                        "App Store bundle '{bundle_label}' provisioning profile '{prov_rel}' enables forbidden `get-task-allow = true`"
                                    ),
                                },
                            );
                        }
                        scan_plist_value_for_252_keys(
                            &plist::Value::Dictionary(p_ent.clone()),
                            &format!("{bundle_label}/{prov_rel}"),
                            issues,
                        );
                    }
                }
                Err(e) => {
                    push_unique_preflight_issue(
                        issues,
                        PreflightIssue {
                            code: "XCLOOM-252-PLIST".into(),
                            severity: "error".into(),
                            message: format!(
                                "malformed provisioning profile '{bundle_label}/{prov_rel}': {e}"
                            ),
                        },
                    );
                }
            },
            _ => {}
        }
    }
}

/// Message of an `XCLOOM-252-SYM` / `XCLOOM-252-DYLIB` issue; [`swift_dynamic_replacement_symbol`]
/// reads it back.
fn macho_252_issue_message(rel_label: &str, kind: &str, detail: &str) -> String {
    format!("'{rel_label}' ({kind}) {detail}")
}

/// The mangled symbol of an `XCLOOM-252-SYM` Swift dynamic-replacement chain entry, `None` for
/// every other issue.
pub(crate) fn swift_dynamic_replacement_symbol(issue: &PreflightIssue) -> Option<&str> {
    if issue.code != "XCLOOM-252-SYM" {
        return None;
    }
    let tag = format!("' ({SWIFT_DYNAMIC_REPLACEMENT_KIND}) ");
    let (_, detail) = issue.message.split_once(tag.as_str())?;
    let (_, rest) = detail.split_once("chain entry '")?;
    rest.split_once('\'').map(|(sym, _)| sym)
}

fn scan_macho_252_fail_closed(
    path: &Path,
    rel_label: &str,
    check_entitlements: bool,
    issues: &mut Vec<PreflightIssue>,
) {
    match scan_macho_file_appstore_252_markers(path) {
        Ok(findings) => {
            for f in findings {
                let code = if f.kind == "dylib_load" {
                    "XCLOOM-252-DYLIB"
                } else {
                    "XCLOOM-252-SYM"
                };
                push_unique_preflight_issue(
                    issues,
                    PreflightIssue {
                        code: code.into(),
                        severity: "error".into(),
                        message: macho_252_issue_message(rel_label, &f.kind, &f.detail),
                    },
                );
            }
        }
        Err(e) => {
            push_unique_preflight_issue(
                issues,
                PreflightIssue {
                    code: "XCLOOM-252-MACHO".into(),
                    severity: "error".into(),
                    message: format!(
                        "malformed or unreadable Mach-O '{rel_label}' failed App Store 2.5.2 scan: {e}"
                    ),
                },
            );
            return;
        }
    }

    match scan_macho_coverage_instrumentation_symbols(path) {
        Ok(cov_hits) => {
            for detail in cov_hits {
                push_unique_preflight_issue(
                    issues,
                    PreflightIssue {
                        code: "XCLOOM-252-COV".into(),
                        severity: "error".into(),
                        message: format!(
                            "App Store Mach-O '{rel_label}' contains development coverage instrumentation ({detail}); rebuild without SanitizerCoverage or LLVM profile flags before App Store submission"
                        ),
                    },
                );
            }
        }
        Err(e) => {
            push_unique_preflight_issue(
                issues,
                PreflightIssue {
                    code: "XCLOOM-252-MACHO".into(),
                    severity: "error".into(),
                    message: format!(
                        "malformed or unreadable Mach-O '{rel_label}' failed coverage instrumentation scan: {e}"
                    ),
                },
            );
            return;
        }
    }

    if check_entitlements {
        if let Err(e) = verify_macho_entitlements_blobs_strict(path) {
            push_unique_preflight_issue(
                issues,
                PreflightIssue {
                    code: "XCLOOM-252-ENT".into(),
                    severity: "error".into(),
                    message: format!(
                        "corrupt embedded code-signature / entitlements SuperBlob in '{rel_label}': {e}"
                    ),
                },
            );
            return;
        }
        match extract_macho_superblob_metadata(path) {
            Ok(Some(sig_meta)) => {
                if sig_meta.any_get_task_allow {
                    push_unique_preflight_issue(
                        issues,
                        PreflightIssue {
                            code: "XCLOOM-252-ENT".into(),
                            severity: "error".into(),
                            message: format!(
                                "App Store Mach-O '{rel_label}' enables forbidden `get-task-allow = true` entitlement"
                            ),
                        },
                    );
                }
                for (slice_idx, slice_ent) in sig_meta.all_entitlements.iter().enumerate() {
                    scan_plist_value_for_252_keys(
                        &plist::Value::Dictionary(slice_ent.clone()),
                        &format!("{rel_label}#entitlements[{slice_idx}]"),
                        issues,
                    );
                }
                for (der_idx, der_ent) in sig_meta.all_der_entitlements.iter().enumerate() {
                    scan_plist_value_for_252_keys(
                        &plist::Value::Dictionary(der_ent.clone()),
                        &format!("{rel_label}#der_entitlements[{der_idx}]"),
                        issues,
                    );
                }
            }
            Ok(None) => {}
            Err(e) => {
                push_unique_preflight_issue(
                    issues,
                    PreflightIssue {
                        code: "XCLOOM-252-MACHO".into(),
                        severity: "error".into(),
                        message: format!(
                            "malformed Mach-O SuperBlob metadata in '{rel_label}': {e}"
                        ),
                    },
                );
            }
        }
    }
}

/// Scan root `.app` and all nested `Frameworks/`, `PlugIns/*.appex`, `Extensions/*.appex`, `Watch/*.app`,
/// and `.xcarchive/dSYMs/*.dSYM` via **BFS (`VecDeque::pop_front()`)** for App Store Review Guideline `2.5.2`
/// XCLoom development-time residue (see [`SCOPE_252`]), failing **CLOSED** on malformed Mach-O/plist/entitlements or cap breaches.
pub fn collect_appstore_252_issues(target: &Path, app_dir: &Path) -> Result<Vec<PreflightIssue>> {
    collect_appstore_252_issues_with_limits(
        target,
        app_dir,
        MAX_252_WALK_DEPTH,
        MAX_252_WALK_VISITED,
    )
}

pub fn collect_appstore_252_issues_with_limits(
    target: &Path,
    app_dir: &Path,
    max_depth: usize,
    max_visited: usize,
) -> Result<Vec<PreflightIssue>> {
    let mut issues = Vec::new();
    let app_label = app_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("App.app");

    let app_meta = match fs::symlink_metadata(app_dir) {
        Ok(m) => m,
        Err(e) => {
            issues.push(PreflightIssue {
                code: "XCLOOM-252-IO".into(),
                severity: "error".into(),
                message: format!(
                    "unable to inspect App Store bundle '{}': {e}",
                    app_dir.display()
                ),
            });
            return Ok(issues);
        }
    };
    if app_meta.file_type().is_symlink() || !app_meta.is_dir() {
        issues.push(PreflightIssue {
            code: "XCLOOM-252-SYMLINK".into(),
            severity: "error".into(),
            message: format!(
                "App Store bundle root '{}' must be a real directory, not a symlink",
                app_dir.display()
            ),
        });
        return Ok(issues);
    }

    let canon_app_root = match fs::canonicalize(app_dir) {
        Ok(c) => c,
        Err(e) => {
            issues.push(PreflightIssue {
                code: "XCLOOM-252-IO".into(),
                severity: "error".into(),
                message: format!(
                    "unable to canonicalize App Store bundle '{}': {e}",
                    app_dir.display()
                ),
            });
            return Ok(issues);
        }
    };
    let is_macos_bundle =
        app_dir.join("Contents").join("MacOS").is_dir() && !app_dir.join("Info.plist").is_file();

    inspect_bundle_252_entitlements_and_profiles_strict(app_dir, app_label, &mut issues);

    // Breadth-first (`VecDeque::pop_front`) lexicographically sorted traversal so sibling trees like
    // `ZZZZ/` can never starve `Frameworks/`, `PlugIns/`, or `Watch/` behind depth/entry caps!
    let mut queue: VecDeque<(PathBuf, usize)> = VecDeque::new();
    queue.push_back((app_dir.to_path_buf(), 0));
    let mut visited = 0usize;

    'bfs: while let Some((dir, depth)) = queue.pop_front() {
        if depth > max_depth {
            push_unique_preflight_issue(
                &mut issues,
                PreflightIssue {
                    code: "XCLOOM-252-LIMIT".into(),
                    severity: "error".into(),
                    message: format!(
                        "bundle '{app_label}' directory depth ({depth}) exceeds App Store 2.5.2 safety cap ({max_depth})"
                    ),
                },
            );
            break;
        }
        visited += 1;
        if visited > max_visited {
            push_unique_preflight_issue(
                &mut issues,
                PreflightIssue {
                    code: "XCLOOM-252-LIMIT".into(),
                    severity: "error".into(),
                    message: format!(
                        "bundle '{app_label}' entry count exceeds App Store 2.5.2 safety cap ({max_visited})"
                    ),
                },
            );
            break;
        }

        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) => {
                push_unique_preflight_issue(
                    &mut issues,
                    PreflightIssue {
                        code: "XCLOOM-252-IO".into(),
                        severity: "error".into(),
                        message: format!(
                            "unreadable directory '{}' during App Store 2.5.2 scan: {e}",
                            dir.display()
                        ),
                    },
                );
                continue;
            }
        };

        let mut sorted: Vec<PathBuf> = Vec::new();
        for ent_res in entries {
            match ent_res {
                Ok(ent) => sorted.push(ent.path()),
                Err(e) => push_unique_preflight_issue(
                    &mut issues,
                    PreflightIssue {
                        code: "XCLOOM-252-IO".into(),
                        severity: "error".into(),
                        message: format!(
                            "unreadable directory entry inside '{}': {e}",
                            dir.display()
                        ),
                    },
                ),
            }
        }
        sorted.sort();

        for p in sorted {
            let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if fname == ".DS_Store" || fname.starts_with("._") {
                continue;
            }

            visited += 1;
            if visited > max_visited {
                push_unique_preflight_issue(
                    &mut issues,
                    PreflightIssue {
                        code: "XCLOOM-252-LIMIT".into(),
                        severity: "error".into(),
                        message: format!(
                            "bundle '{app_label}' entry count exceeds App Store 2.5.2 safety cap ({max_visited})"
                        ),
                    },
                );
                break 'bfs;
            }

            let rel = format!(
                "{app_label}/{}",
                p.strip_prefix(app_dir)
                    .unwrap_or(&p)
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/")
            );

            let sm = match fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(e) => {
                    push_unique_preflight_issue(
                        &mut issues,
                        PreflightIssue {
                            code: "XCLOOM-252-IO".into(),
                            severity: "error".into(),
                            message: format!(
                                "unreadable metadata for '{rel}' during App Store 2.5.2 scan: {e}"
                            ),
                        },
                    );
                    continue;
                }
            };

            if sm.file_type().is_symlink() {
                let Ok(link_target) = fs::read_link(&p) else {
                    push_unique_preflight_issue(
                        &mut issues,
                        PreflightIssue {
                            code: "XCLOOM-252-SYMLINK".into(),
                            severity: "error".into(),
                            message: format!(
                                "unreadable symbolic link '{rel}' in App Store bundle"
                            ),
                        },
                    );
                    continue;
                };
                let target_s = link_target.to_string_lossy();
                let link_rel = p.strip_prefix(app_dir).unwrap_or(&p);
                if symlink_target_escapes_root(link_rel, &link_target) {
                    push_unique_preflight_issue(
                        &mut issues,
                        PreflightIssue {
                            code: "XCLOOM-252-SYMLINK".into(),
                            severity: "error".into(),
                            message: format!(
                                "illegal symbolic link '{rel}' -> '{target_s}' (absolute target or parent traversal out of the App Store bundle)"
                            ),
                        },
                    );
                    continue;
                }
                match fs::canonicalize(&p) {
                    Err(_) => {
                        push_unique_preflight_issue(
                            &mut issues,
                            PreflightIssue {
                                code: "XCLOOM-252-SYMLINK".into(),
                                severity: "error".into(),
                                message: format!(
                                    "dangling symbolic link '{rel}' -> '{target_s}' in App Store bundle"
                                ),
                            },
                        );
                    }
                    Ok(canon_t) => {
                        if !canon_t.starts_with(&canon_app_root) {
                            push_unique_preflight_issue(
                                &mut issues,
                                PreflightIssue {
                                    code: "XCLOOM-252-SYMLINK".into(),
                                    severity: "error".into(),
                                    message: format!(
                                        "symbolic link '{rel}' escapes App Store bundle root"
                                    ),
                                },
                            );
                        } else if canon_t.is_dir()
                            && !(is_macos_bundle && rel.contains(".framework/"))
                        {
                            push_unique_preflight_issue(
                                &mut issues,
                                PreflightIssue {
                                    code: "XCLOOM-252-SYMLINK".into(),
                                    severity: "error".into(),
                                    message: format!(
                                        "directory symbolic link '{rel}' -> '{target_s}' is forbidden in App Store bundle"
                                    ),
                                },
                            );
                        }
                    }
                }
                continue;
            }

            let ext = p
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();

            if sm.is_dir() {
                if matches!(ext.as_str(), "app" | "appex" | "xpc" | "framework") {
                    inspect_bundle_252_entitlements_and_profiles_strict(&p, &rel, &mut issues);
                }
                let next_depth = depth + 1;
                if next_depth > max_depth {
                    push_unique_preflight_issue(
                        &mut issues,
                        PreflightIssue {
                            code: "XCLOOM-252-LIMIT".into(),
                            severity: "error".into(),
                            message: format!(
                                "bundle '{rel}' directory depth ({next_depth}) exceeds App Store 2.5.2 safety cap ({max_depth})"
                            ),
                        },
                    );
                    break 'bfs;
                }
                queue.push_back((p, next_depth));
                continue;
            }

            if !sm.is_file() {
                continue;
            }

            if is_forbidden_252_dylib_name(fname) {
                push_unique_preflight_issue(
                    &mut issues,
                    PreflightIssue {
                        code: "XCLOOM-252-DYLIB".into(),
                        severity: "error".into(),
                        message: format!(
                            "App Store bundle embeds XCLoom development-time runtime/probe library '{rel}'"
                        ),
                    },
                );
            }

            if fname == "Info.plist" || matches!(ext.as_str(), "plist" | "entitlements" | "xcent") {
                scan_bundle_plist_file_for_252(
                    &p,
                    &rel,
                    &plist_role_for_252(fname, &ext),
                    sm.len(),
                    &mut issues,
                );
            }

            let force_macho = ext == "dylib";
            match is_macho_candidate_for_252_scan(&p, force_macho) {
                Ok(true) => {
                    scan_macho_252_fail_closed(&p, &rel, true, &mut issues);
                }
                Ok(false) => {}
                Err(e) => {
                    push_unique_preflight_issue(
                        &mut issues,
                        PreflightIssue {
                            code: "XCLOOM-252-IO".into(),
                            severity: "error".into(),
                            message: format!(
                                "failed reading file '{rel}' during App Store 2.5.2 scan: {e}"
                            ),
                        },
                    );
                }
            }
        }
    }

    if target.is_dir() && target.extension().and_then(|s| s.to_str()) == Some("xcarchive") {
        let dsym_issues =
            collect_archive_dsyms_252_issues_with_limits(target, max_depth, max_visited)?;
        for iss in dsym_issues {
            push_unique_preflight_issue(&mut issues, iss);
        }
    }

    Ok(issues)
}

pub(crate) fn collect_archive_dsyms_252_issues_with_limits(
    archive_path: &Path,
    max_depth: usize,
    max_visited: usize,
) -> Result<Vec<PreflightIssue>> {
    let mut issues = Vec::new();
    let dsyms_dir = archive_path.join("dSYMs");
    let dsyms_meta = match fs::symlink_metadata(&dsyms_dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(issues),
        Err(e) => {
            issues.push(PreflightIssue {
                code: "XCLOOM-252-IO".into(),
                severity: "error".into(),
                message: format!("unable to inspect '{}': {e}", dsyms_dir.display()),
            });
            return Ok(issues);
        }
    };
    if dsyms_meta.file_type().is_symlink() || !dsyms_meta.is_dir() {
        issues.push(PreflightIssue {
            code: "XCLOOM-252-SYMLINK".into(),
            severity: "error".into(),
            message: format!(
                "archive dSYMs path '{}' must be a real directory, not a symlink",
                dsyms_dir.display()
            ),
        });
        return Ok(issues);
    }

    let mut queue: VecDeque<(PathBuf, usize)> = VecDeque::new();
    queue.push_back((dsyms_dir.clone(), 0));
    let mut visited = 0usize;

    'bfs: while let Some((dir, depth)) = queue.pop_front() {
        if depth > max_depth {
            push_unique_preflight_issue(
                &mut issues,
                PreflightIssue {
                    code: "XCLOOM-252-LIMIT".into(),
                    severity: "error".into(),
                    message: format!(
                        "dSYMs directory depth ({depth}) exceeds App Store 2.5.2 safety cap ({max_depth})"
                    ),
                },
            );
            break;
        }
        visited += 1;
        if visited > max_visited {
            push_unique_preflight_issue(
                &mut issues,
                PreflightIssue {
                    code: "XCLOOM-252-LIMIT".into(),
                    severity: "error".into(),
                    message: format!(
                        "dSYMs entry count exceeds App Store 2.5.2 safety cap ({max_visited})"
                    ),
                },
            );
            break;
        }

        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) => {
                push_unique_preflight_issue(
                    &mut issues,
                    PreflightIssue {
                        code: "XCLOOM-252-IO".into(),
                        severity: "error".into(),
                        message: format!("unreadable dSYMs directory '{}': {e}", dir.display()),
                    },
                );
                continue;
            }
        };
        let mut sorted: Vec<PathBuf> = Vec::new();
        for er in entries {
            match er {
                Ok(ent) => sorted.push(ent.path()),
                Err(e) => push_unique_preflight_issue(
                    &mut issues,
                    PreflightIssue {
                        code: "XCLOOM-252-IO".into(),
                        severity: "error".into(),
                        message: format!("unreadable entry inside '{}': {e}", dir.display()),
                    },
                ),
            }
        }
        sorted.sort();

        for p in sorted {
            let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if fname == ".DS_Store" || fname.starts_with("._") {
                continue;
            }
            visited += 1;
            if visited > max_visited {
                push_unique_preflight_issue(
                    &mut issues,
                    PreflightIssue {
                        code: "XCLOOM-252-LIMIT".into(),
                        severity: "error".into(),
                        message: format!(
                            "dSYMs entry count exceeds App Store 2.5.2 safety cap ({max_visited})"
                        ),
                    },
                );
                break 'bfs;
            }
            let rel = format!(
                "dSYMs/{}",
                p.strip_prefix(&dsyms_dir)
                    .unwrap_or(&p)
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/")
            );
            let sm = match fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(e) => {
                    push_unique_preflight_issue(
                        &mut issues,
                        PreflightIssue {
                            code: "XCLOOM-252-IO".into(),
                            severity: "error".into(),
                            message: format!("unreadable metadata for '{rel}': {e}"),
                        },
                    );
                    continue;
                }
            };
            if sm.file_type().is_symlink() {
                push_unique_preflight_issue(
                    &mut issues,
                    PreflightIssue {
                        code: "XCLOOM-252-SYMLINK".into(),
                        severity: "error".into(),
                        message: format!("symbolic link '{rel}' is forbidden inside archive dSYMs"),
                    },
                );
                continue;
            }
            if sm.is_dir() {
                let next_depth = depth + 1;
                if next_depth > max_depth {
                    push_unique_preflight_issue(
                        &mut issues,
                        PreflightIssue {
                            code: "XCLOOM-252-LIMIT".into(),
                            severity: "error".into(),
                            message: format!(
                                "dSYMs '{rel}' depth ({next_depth}) exceeds App Store 2.5.2 safety cap ({max_depth})"
                            ),
                        },
                    );
                    break 'bfs;
                }
                queue.push_back((p, next_depth));
                continue;
            }
            if !sm.is_file() {
                continue;
            }
            if is_forbidden_252_dylib_name(fname) {
                push_unique_preflight_issue(
                    &mut issues,
                    PreflightIssue {
                        code: "XCLOOM-252-DYLIB".into(),
                        severity: "error".into(),
                        message: format!(
                            "archive dSYMs embed XCLoom development-time runtime/probe library '{rel}'"
                        ),
                    },
                );
            }
            let ext = p
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if fname == "Info.plist" || ext == "plist" {
                scan_bundle_plist_file_for_252(
                    &p,
                    &rel,
                    &plist_role_for_252(fname, &ext),
                    sm.len(),
                    &mut issues,
                );
                continue;
            }

            let in_dwarf_dir = p
                .parent()
                .and_then(|par| par.file_name())
                .and_then(|s| s.to_str())
                == Some("DWARF");
            let force_macho = in_dwarf_dir || ext == "dylib";
            match is_macho_candidate_for_252_scan(&p, force_macho) {
                Ok(true) => {
                    scan_macho_252_fail_closed(&p, &rel, false, &mut issues);
                }
                Ok(false) => {}
                Err(e) => {
                    push_unique_preflight_issue(
                        &mut issues,
                        PreflightIssue {
                            code: "XCLOOM-252-IO".into(),
                            severity: "error".into(),
                            message: format!("unreadable dSYM file '{rel}': {e}"),
                        },
                    );
                }
            }
        }
    }

    Ok(issues)
}

/// Fail-closed App Store Guideline `2.5.2` gate over `.xcarchive/dSYMs/*.dSYM` (used alongside `.ipa`
/// verification when `pack_ipa_from_archive` re-signs an intermediate archive's `.app` into `.ipa`).
pub fn enforce_archive_dsyms_252_hard_gate(archive_path: &Path) -> Result<()> {
    let issues = collect_archive_dsyms_252_issues_with_limits(
        archive_path,
        MAX_252_WALK_DEPTH,
        MAX_252_WALK_VISITED,
    )?;
    if !issues.is_empty() {
        bail!(
            "App Store Guideline 2.5.2 residue gate rejected archive dSYMs in '{}' ({} XCLOOM-252-* finding(s); {SCOPE_252}; cannot be bypassed with --skip-preflight): {}",
            archive_path.display(),
            issues.len(),
            serde_json::to_string(&issues)?
        );
    }
    Ok(())
}

/// Un-bypassable App Store Review Guideline `2.5.2` XCLoom-residue gate (see [`SCOPE_252`]) on `.ipa`, `.app`, or `.xcarchive`.
/// Enforced unconditionally on App Store / TestFlight submissions even when `--skip-preflight` is passed!
pub fn enforce_appstore_252_hard_gate(target: &Path) -> Result<()> {
    if fs::symlink_metadata(target).is_err() {
        bail!(
            "App Store 2.5.2 gate target does not exist: {}",
            target.display()
        );
    }
    let mut stage_tmp: Option<tempfile::TempDir> = None;
    let app_dirs = resolve_app_bundles_for_preflight(target, &mut stage_tmp)?;
    let mut all_issues = Vec::new();
    for app_dir in &app_dirs {
        for iss in collect_appstore_252_issues(target, app_dir)? {
            push_unique_preflight_issue(&mut all_issues, iss);
        }
    }
    if !all_issues.is_empty() {
        bail!(
            "App Store Guideline 2.5.2 residue gate rejected '{}' ({} XCLOOM-252-* finding(s); {SCOPE_252}; cannot be bypassed with --skip-preflight): {}",
            target.display(),
            all_issues.len(),
            format_issue_list(&all_issues)
        );
    }
    Ok(())
}

pub fn enforce_appstore_preflight(target: &Path) -> Result<()> {
    enforce_appstore_upload_gates(target, false)
}

/// Every gate an App Store / TestFlight upload passes. `skip_preflight` (`--skip-preflight`) skips
/// only the ITMS findings App Store Connect may judge differently; the Guideline 2.5.2 residue scan
/// and the signing facts that make an upload impossible ([`is_upload_impossible_issue`]) always run.
pub fn enforce_appstore_upload_gates(target: &Path, skip_preflight: bool) -> Result<()> {
    enforce_appstore_252_hard_gate(target)?;
    let pre = preflight_artifact(target, "app-store")?;
    if skip_preflight {
        require_upload_possible(&pre)
    } else {
        require_appstore_preflight_ok(&pre)
    }
}

/// Findings of an App Store preflight report that no flag can skip, see [`is_upload_impossible_issue`].
pub fn upload_impossible_issues(pre: &PreflightReport) -> Vec<PreflightIssue> {
    pre.issues
        .iter()
        .filter(|i| is_upload_impossible_issue(i))
        .cloned()
        .collect()
}

/// Fails when the report has a finding that makes an App Store upload impossible.
pub fn require_upload_possible(pre: &PreflightReport) -> Result<()> {
    let blockers = upload_impossible_issues(pre);
    if !blockers.is_empty() {
        bail!(
            "App Store Connect cannot accept {} ({} signing finding(s); --skip-preflight does not skip these): {}",
            pre.target,
            blockers.len(),
            format_issue_list(&blockers)
        );
    }
    Ok(())
}

/// The upload gate over an App Store preflight report: fails when the report has errors.
pub fn require_appstore_preflight_ok(pre: &PreflightReport) -> Result<()> {
    if !pre.ok {
        let errors: Vec<PreflightIssue> = pre
            .issues
            .iter()
            .filter(|i| i.severity == "error")
            .cloned()
            .collect();
        bail!(
            "xcloom preflight blocked App Store upload ({} error(s); pass --skip-preflight to override non-2.5.2 ITMS checks): {}",
            errors.len(),
            format_issue_list(&errors)
        );
    }
    Ok(())
}

/// `CODE: message; CODE: message` for an error message. Callers that need the findings as data
/// read the report's `issues` array instead.
pub fn format_issue_list(issues: &[PreflightIssue]) -> String {
    issues
        .iter()
        .map(|i| format!("{}: {}", i.code, i.message))
        .collect::<Vec<_>>()
        .join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_stripped_macho_64_with_section(segname: &str, sectname: &str) -> Vec<u8> {
        let mut buf = vec![0u8; 4096];
        // Mach-O 64-bit little-endian header (32 bytes)
        buf[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes()); // MH_MAGIC_64
        buf[4..8].copy_from_slice(&0x0100_000Cu32.to_le_bytes()); // CPU_TYPE_ARM64
        buf[8..12].copy_from_slice(&0u32.to_le_bytes());
        buf[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
        buf[16..20].copy_from_slice(&1u32.to_le_bytes()); // ncmds = 1 (no LC_SYMTAB)
        buf[20..24].copy_from_slice(&(72u32 + 80u32).to_le_bytes()); // sizeofcmds
        buf[24..28].copy_from_slice(&0u32.to_le_bytes());
        buf[28..32].copy_from_slice(&0u32.to_le_bytes());

        // LC_SEGMENT_64 (72 bytes) + 1 section_64 (80 bytes) = 152 bytes @ offset 32
        buf[32..36].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
        buf[36..40].copy_from_slice(&(72u32 + 80u32).to_le_bytes());
        let seg_bytes = segname.as_bytes();
        let seg_len = seg_bytes.len().min(16);
        buf[40..40 + seg_len].copy_from_slice(&seg_bytes[..seg_len]);
        buf[56..64].copy_from_slice(&0x1_0000_4000u64.to_le_bytes()); // vmaddr
        buf[64..72].copy_from_slice(&0x1000u64.to_le_bytes()); // vmsize
        buf[72..80].copy_from_slice(&0u64.to_le_bytes()); // fileoff
        buf[80..88].copy_from_slice(&0x1000u64.to_le_bytes()); // filesize
        buf[88..92].copy_from_slice(&3u32.to_le_bytes()); // maxprot
        buf[92..96].copy_from_slice(&3u32.to_le_bytes()); // initprot
        buf[96..100].copy_from_slice(&1u32.to_le_bytes()); // nsects = 1
        buf[100..104].copy_from_slice(&0u32.to_le_bytes()); // flags

        // section_64 @ offset 104
        let sect_bytes = sectname.as_bytes();
        let sect_len = sect_bytes.len().min(16);
        buf[104..104 + sect_len].copy_from_slice(&sect_bytes[..sect_len]);
        buf[120..120 + seg_len].copy_from_slice(&seg_bytes[..seg_len]);
        buf[136..144].copy_from_slice(&0x1_0000_4000u64.to_le_bytes()); // addr
        buf[144..152].copy_from_slice(&16u64.to_le_bytes()); // size
        buf[152..156].copy_from_slice(&0x200u32.to_le_bytes()); // offset
        buf
    }

    #[test]
    fn stripped_macho_with_xcloom_scov_section_triggers_xcloom_252_cov() {
        let td = tempfile::tempdir().unwrap();

        let scov_path = td.path().join("stripped_scov_bin");
        fs::write(
            &scov_path,
            build_stripped_macho_64_with_section("__DATA", "__xcloom_scov"),
        )
        .unwrap();

        let hits = scan_macho_coverage_instrumentation_symbols(&scov_path).unwrap();
        assert!(
            hits.iter().any(|h| h.contains("__DATA,__xcloom_scov")),
            "expected __DATA,__xcloom_scov detection, got: {hits:?}"
        );

        let mut issues = Vec::new();
        scan_macho_252_fail_closed(&scov_path, "App.app/App", false, &mut issues);
        assert!(
            issues
                .iter()
                .any(|i| i.code == "XCLOOM-252-COV" && i.message.contains("__xcloom_scov")),
            "expected XCLOOM-252-COV issue for stripped __DATA,__xcloom_scov Mach-O, got: {issues:?}"
        );

        // Legacy __xcloom_sancov name remains detected too.
        let legacy_path = td.path().join("stripped_sancov_bin");
        fs::write(
            &legacy_path,
            build_stripped_macho_64_with_section("__DATA", "__xcloom_sancov"),
        )
        .unwrap();
        let legacy_hits = scan_macho_coverage_instrumentation_symbols(&legacy_path).unwrap();
        assert!(
            legacy_hits
                .iter()
                .any(|h| h.contains("__DATA,__xcloom_sancov")),
            "expected __DATA,__xcloom_sancov detection, got: {legacy_hits:?}"
        );

        // Clean stripped Mach-O produces zero coverage findings.
        let clean_path = td.path().join("stripped_clean_bin");
        fs::write(
            &clean_path,
            build_stripped_macho_64_with_section("__DATA", "__data"),
        )
        .unwrap();
        let clean_hits = scan_macho_coverage_instrumentation_symbols(&clean_path).unwrap();
        assert!(clean_hits.is_empty(), "unexpected hits: {clean_hits:?}");
    }

    fn build_macho_64_with_lc_load_dylib(dylib_path: &str) -> Vec<u8> {
        let mut name_bytes = dylib_path.as_bytes().to_vec();
        name_bytes.push(0);
        while !name_bytes.len().is_multiple_of(8) {
            name_bytes.push(0);
        }
        let dylib_cmd_size = (24 + name_bytes.len()) as u32;
        let seg_cmd_size = 72u32 + 80u32;
        let sizeofcmds = seg_cmd_size + dylib_cmd_size;

        let mut buf = vec![0u8; 4096];
        buf[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes()); // MH_MAGIC_64
        buf[4..8].copy_from_slice(&0x0100_000Cu32.to_le_bytes()); // CPU_TYPE_ARM64
        buf[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
        buf[16..20].copy_from_slice(&2u32.to_le_bytes()); // ncmds = 2
        buf[20..24].copy_from_slice(&sizeofcmds.to_le_bytes());

        // LC_SEGMENT_64 (__TEXT, __text)
        let mut off = 32usize;
        buf[off..off + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
        buf[off + 4..off + 8].copy_from_slice(&seg_cmd_size.to_le_bytes());
        buf[off + 8..off + 14].copy_from_slice(b"__TEXT");
        buf[off + 24..off + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
        buf[off + 32..off + 40].copy_from_slice(&0x1000u64.to_le_bytes());
        buf[off + 48..off + 56].copy_from_slice(&0x1000u64.to_le_bytes());
        buf[off + 64..off + 68].copy_from_slice(&1u32.to_le_bytes());
        let sect_off = off + 72;
        buf[sect_off..sect_off + 6].copy_from_slice(b"__text");
        buf[sect_off + 16..sect_off + 22].copy_from_slice(b"__TEXT");
        buf[sect_off + 32..sect_off + 40].copy_from_slice(&0x1_0000_0400u64.to_le_bytes());
        buf[sect_off + 40..sect_off + 48].copy_from_slice(&16u64.to_le_bytes());
        buf[sect_off + 48..sect_off + 52].copy_from_slice(&0x400u32.to_le_bytes());
        off += seg_cmd_size as usize;

        // LC_LOAD_DYLIB (0x0000_000C)
        buf[off..off + 4].copy_from_slice(&0x0000_000Cu32.to_le_bytes());
        buf[off + 4..off + 8].copy_from_slice(&dylib_cmd_size.to_le_bytes());
        buf[off + 8..off + 12].copy_from_slice(&24u32.to_le_bytes()); // name offset
        buf[off + 24..off + 24 + name_bytes.len()].copy_from_slice(&name_bytes);
        buf
    }

    fn build_macho_64_with_swift_tx_slot() -> Vec<u8> {
        // Minimal 64-bit Mach-O containing `__DATA,__data` + `LC_SYMTAB` with `_$s4Demo3FooV4bodyQrvgTX`.
        let sym_name = b"\0_$s4Demo3FooV4bodyQrvgTX\0";
        let symoff = 0x400u32;
        let stroff = 0x420u32;
        let seg_cmd_size = 72u32 + 80u32;
        let symtab_cmd_size = 24u32;
        let sizeofcmds = seg_cmd_size + symtab_cmd_size;

        let mut buf = vec![0u8; 4096];
        buf[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
        buf[4..8].copy_from_slice(&0x0100_000Cu32.to_le_bytes());
        buf[12..16].copy_from_slice(&2u32.to_le_bytes());
        buf[16..20].copy_from_slice(&2u32.to_le_bytes());
        buf[20..24].copy_from_slice(&sizeofcmds.to_le_bytes());

        let mut off = 32usize;
        buf[off..off + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
        buf[off + 4..off + 8].copy_from_slice(&seg_cmd_size.to_le_bytes());
        buf[off + 8..off + 14].copy_from_slice(b"__DATA");
        buf[off + 24..off + 32].copy_from_slice(&0x1_0000_4000u64.to_le_bytes());
        buf[off + 32..off + 40].copy_from_slice(&0x1000u64.to_le_bytes());
        buf[off + 48..off + 56].copy_from_slice(&0x1000u64.to_le_bytes());
        buf[off + 64..off + 68].copy_from_slice(&1u32.to_le_bytes());
        let sect_off = off + 72;
        buf[sect_off..sect_off + 6].copy_from_slice(b"__data");
        buf[sect_off + 16..sect_off + 22].copy_from_slice(b"__DATA");
        buf[sect_off + 32..sect_off + 40].copy_from_slice(&0x1_0000_4200u64.to_le_bytes());
        buf[sect_off + 40..sect_off + 48].copy_from_slice(&16u64.to_le_bytes());
        buf[sect_off + 48..sect_off + 52].copy_from_slice(&0x200u32.to_le_bytes());
        off += seg_cmd_size as usize;

        // LC_SYMTAB (0x02)
        buf[off..off + 4].copy_from_slice(&0x0000_0002u32.to_le_bytes());
        buf[off + 4..off + 8].copy_from_slice(&symtab_cmd_size.to_le_bytes());
        buf[off + 8..off + 12].copy_from_slice(&symoff.to_le_bytes());
        buf[off + 12..off + 16].copy_from_slice(&1u32.to_le_bytes()); // nsyms = 1
        buf[off + 16..off + 20].copy_from_slice(&stroff.to_le_bytes());
        buf[off + 20..off + 24].copy_from_slice(&(sym_name.len() as u32).to_le_bytes());

        // nlist_64 (16 bytes) @ symoff: n_strx=1, n_type=N_SECT(0x0E), n_sect=1, n_desc=0, n_value=0x1_0000_4200
        let s = symoff as usize;
        buf[s..s + 4].copy_from_slice(&1u32.to_le_bytes());
        buf[s + 4] = 0x0E; // N_SECT
        buf[s + 5] = 1; // section 1 (__DATA,__data)
        buf[s + 8..s + 16].copy_from_slice(&0x1_0000_4200u64.to_le_bytes());

        // string table @ stroff
        let st = stroff as usize;
        buf[st..st + sym_name.len()].copy_from_slice(sym_name);
        buf
    }

    #[test]
    fn negative_fixtures_reject_hot_kernel_dev_overlay_and_tx_slots_under_guideline_252() {
        let td = tempfile::tempdir().unwrap();

        for dylib in [
            "@executable_path/Frameworks/libXCLoomHotKernel.dylib",
            "@executable_path/Frameworks/libXCLoomDevOverlay.dylib",
        ] {
            let bin = td
                .path()
                .join(dylib.rsplit('/').next().unwrap().replace(".dylib", "_app"));
            fs::write(&bin, build_macho_64_with_lc_load_dylib(dylib)).unwrap();
            let mut issues = Vec::new();
            scan_macho_252_fail_closed(&bin, "App.app/App", false, &mut issues);
            assert!(
                issues
                    .iter()
                    .any(|i| i.code == "XCLOOM-252-DYLIB" && i.message.contains(dylib)),
                "Guideline 2.5.2 preflight MUST reject `{dylib}`, got: {issues:?}"
            );
            assert!(
                xcloom_core::macho::is_forbidden_252_dylib_name(dylib),
                "is_forbidden_252_dylib_name must flag `{dylib}`"
            );
        }

        let tx_bin = td.path().join("app_with_tx_slot");
        fs::write(&tx_bin, build_macho_64_with_swift_tx_slot()).unwrap();
        let mut tx_issues = Vec::new();
        scan_macho_252_fail_closed(&tx_bin, "App.app/App", false, &mut tx_issues);
        assert!(
            tx_issues.iter().any(|i| i.code == "XCLOOM-252-SYM"
                && i.severity == "error"
                && i.message.contains("swift_implicit_dynamic")
                && i.message.contains("TX")),
            "Guideline 2.5.2 preflight MUST reject Swift dynamic-replacement `_TX` slot, got: {tx_issues:?}"
        );
    }
}
