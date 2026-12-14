//! Regular-file, property-list, provisioning-profile, `Assets.car`, and codesign comparison
//! routines for the archive diff oracle.

use super::macho::compare_macho_files;
use super::{ArchiveDiffMismatch, NormalizedDifference, TreeEntryInfo, TreeNodeKind};
use crate::archive::read_archived_entitlements;
use anyhow::{Context, Result};
use plist::{Dictionary, Value as PlistValue};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use xcloom_core::macho::is_macho_or_fat_file;
use xcloom_core::plist_ext::{extract_cms_plist, read_plist_preserving_format};

#[derive(Default)]
pub(super) struct CompareCounters {
    pub(super) plists_compared: usize,
    pub(super) plist_resources_compared: usize,
    pub(super) plist_resources_parsed: usize,
    pub(super) machos_compared: usize,
    pub(super) profiles_compared: usize,
    pub(super) files_hashed: usize,
}

pub(super) struct DiffContext<'a> {
    pub(super) is_xcarchive: bool,
    pub(super) ignore_set: &'a BTreeSet<&'a str>,
    pub(super) counters: &'a mut CompareCounters,
    pub(super) mismatches: &'a mut Vec<ArchiveDiffMismatch>,
    pub(super) normalized: &'a mut Vec<NormalizedDifference>,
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

fn is_code_signature_rel_path(rel: &str) -> bool {
    rel.split('/').any(|c| c == "_CodeSignature")
}

/// Streaming SHA-256 of a whole file.
pub(super) fn sha256_file(path: &Path) -> Result<[u8; 32]> {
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

pub(super) fn short_hex(d: &[u8]) -> String {
    hex::encode(&d[..d.len().min(8)])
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
pub(super) fn diff_plists_with_normalization(
    (rel, category): (&str, &str),
    lhs: Dictionary,
    rhs: Dictionary,
    ignore_set: &BTreeSet<&str>,
    kind_for: &dyn Fn(&str) -> &'static str,
    mismatches: &mut Vec<ArchiveDiffMismatch>,
    normalized: &mut Vec<NormalizedDifference>,
) -> bool {
    let mut raw = Vec::new();
    diff_plist_dictionaries(rel, category, "", &lhs, &rhs, &mut raw);
    let lf = filter_plist_value(&PlistValue::Dictionary(lhs), "", ignore_set)
        .into_dictionary()
        .unwrap_or_default();
    let rf = filter_plist_value(&PlistValue::Dictionary(rhs), "", ignore_set)
        .into_dictionary()
        .unwrap_or_default();
    let mut kept = Vec::new();
    diff_plist_dictionaries(rel, category, "", &lf, &rf, &mut kept);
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

#[cfg(target_os = "macos")]
pub(super) fn verify_and_extract_bundle_codesign(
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
pub(super) fn verify_and_extract_bundle_codesign(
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

pub(super) fn discover_all_apps_and_extensions_under(root: &Path) -> Vec<PathBuf> {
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

fn compare_info_plist(
    rel: &str,
    le: &TreeEntryInfo,
    re: &TreeEntryInfo,
    lsz: u64,
    rsz: u64,
    ctx: &mut DiffContext<'_>,
) -> Result<()> {
    ctx.counters.plists_compared += 1;
    match (
        read_plist_preserving_format(&le.abs_path),
        read_plist_preserving_format(&re.abs_path),
    ) {
        (Ok((ld, _)), Ok((rd, _))) => {
            let archive_root_plist = ctx.is_xcarchive && rel == "Info.plist";
            let mut set = ctx.ignore_set.clone();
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
                (rel, "info_plist"),
                ld,
                rd,
                &set,
                &kind_for,
                ctx.mismatches,
                ctx.normalized,
            );
            if equal && sha256_file(&le.abs_path)? != sha256_file(&re.abs_path)? {
                ctx.normalized.push(NormalizedDifference {
                    kind: "plist_serialization".into(),
                    path: rel.to_string(),
                    detail: format!("same dictionary, different bytes (lhs={lsz}B vs rhs={rsz}B)"),
                });
            }
        }
        (Err(e), _) => ctx.mismatches.push(ArchiveDiffMismatch {
            category: "info_plist".to_string(),
            path: rel.to_string(),
            detail: format!("failed parsing lhs Info.plist: {e}"),
        }),
        (_, Err(e)) => ctx.mismatches.push(ArchiveDiffMismatch {
            category: "info_plist".to_string(),
            path: rel.to_string(),
            detail: format!("failed parsing rhs Info.plist: {e}"),
        }),
    }
    Ok(())
}

fn compare_provisioning_profile(
    rel: &str,
    le: &TreeEntryInfo,
    re: &TreeEntryInfo,
    ctx: &mut DiffContext<'_>,
) {
    ctx.counters.profiles_compared += 1;
    let l_raw = fs::read(&le.abs_path).unwrap_or_default();
    let r_raw = fs::read(&re.abs_path).unwrap_or_default();
    if l_raw == r_raw {
        return;
    }
    match (extract_cms_plist(&l_raw), extract_cms_plist(&r_raw)) {
        (Ok(lp), Ok(rp)) => {
            let equal = diff_plists_with_normalization(
                (rel, "provisioning_profile"),
                lp,
                rp,
                ctx.ignore_set,
                &|_| "ignored_plist_key",
                ctx.mismatches,
                ctx.normalized,
            );
            if equal {
                ctx.normalized.push(NormalizedDifference {
                    kind: "provisioning_profile_envelope".into(),
                    path: rel.to_string(),
                    detail: "same decoded profile payload, different CMS envelope bytes".into(),
                });
            }
        }
        (Err(e), _) => ctx.mismatches.push(ArchiveDiffMismatch {
            category: "provisioning_profile".to_string(),
            path: rel.to_string(),
            detail: format!("invalid lhs provisioning profile: {e}"),
        }),
        (_, Err(e)) => ctx.mismatches.push(ArchiveDiffMismatch {
            category: "provisioning_profile".to_string(),
            path: rel.to_string(),
            detail: format!("invalid rhs provisioning profile: {e}"),
        }),
    }
}

fn try_compare_plist_resource(
    rel: &str,
    le: &TreeEntryInfo,
    re: &TreeEntryInfo,
    lsz: u64,
    rsz: u64,
    differ: bool,
    ctx: &mut DiffContext<'_>,
) -> Option<&'static str> {
    ctx.counters.plist_resources_compared += 1;
    if !differ {
        return None;
    }
    match (
        read_plist_value(&le.abs_path),
        read_plist_value(&re.abs_path),
    ) {
        (Some(lv), Some(rv)) => {
            ctx.counters.plist_resources_parsed += 1;
            let equal = match (lv, rv) {
                (PlistValue::Dictionary(ld), PlistValue::Dictionary(rd)) => {
                    diff_plists_with_normalization(
                        (rel, "plist_resource"),
                        ld,
                        rd,
                        &BTreeSet::new(),
                        &|_| "plist_serialization",
                        ctx.mismatches,
                        ctx.normalized,
                    )
                }
                (lv, rv) if lv == rv => true,
                _ => {
                    ctx.mismatches.push(ArchiveDiffMismatch {
                        category: "plist_resource".to_string(),
                        path: rel.to_string(),
                        detail: "parsed plist values differ (root is not a dictionary)".into(),
                    });
                    false
                }
            };
            if equal {
                ctx.normalized.push(NormalizedDifference {
                    kind: "plist_serialization".into(),
                    path: rel.to_string(),
                    detail: format!(
                        "compared as parsed plist values: equal; bytes differ (lhs={lsz}B vs rhs={rsz}B, key order or encoding)"
                    ),
                });
            }
            None
        }
        _ => Some(" (not a binary or XML plist; compared as bytes)"),
    }
}

fn try_compare_assets_car(
    rel: &str,
    le: &TreeEntryInfo,
    re: &TreeEntryInfo,
    lsz: u64,
    rsz: u64,
    ctx: &mut DiffContext<'_>,
) -> bool {
    let is_bom = |p: &Path| -> bool {
        xcloom_core::fs_safe::read_bounded_regular_prefix(p, 8)
            .is_ok_and(|b| b.as_slice() == b"BOMStore")
    };
    if !is_bom(&le.abs_path) || !is_bom(&re.abs_path) {
        return false;
    }
    match crate::archive_parity::compare_assets_car(&le.abs_path, &re.abs_path) {
        Ok(car_rep) if car_rep.equivalent => {
            ctx.normalized.push(NormalizedDifference {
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
            true
        }
        Ok(car_rep) => {
            for cm in car_rep.mismatches {
                ctx.mismatches.push(ArchiveDiffMismatch {
                    category: "assets_car".to_string(),
                    path: rel.to_string(),
                    detail: cm,
                });
            }
            true
        }
        Err(_) => false,
    }
}

pub(super) fn compare_regular_files(
    rel: &str,
    le: &TreeEntryInfo,
    re: &TreeEntryInfo,
    ctx: &mut DiffContext<'_>,
) -> Result<()> {
    let (lsz, rsz) = match (&le.kind, &re.kind) {
        (TreeNodeKind::RegularFile { size: l, .. }, TreeNodeKind::RegularFile { size: r, .. }) => {
            (*l, *r)
        }
        _ => return Ok(()),
    };

    if is_info_plist_rel_path(rel) {
        return compare_info_plist(rel, le, re, lsz, rsz, ctx);
    }

    if is_provisioning_profile_rel_path(rel) {
        compare_provisioning_profile(rel, le, re, ctx);
        return Ok(());
    }

    if is_code_signature_rel_path(rel) {
        if sha256_file(&le.abs_path)? != sha256_file(&re.abs_path)? {
            ctx.normalized.push(NormalizedDifference {
                kind: "code_signature_resources".into(),
                path: rel.to_string(),
                detail: format!("signature resource bytes differ (lhs={lsz}B vs rhs={rsz}B)"),
            });
        }
        return Ok(());
    }

    let l_macho = is_macho_or_fat_file(&le.abs_path);
    let r_macho = is_macho_or_fat_file(&re.abs_path);
    if l_macho && r_macho {
        return compare_macho_files(rel, le, re, ctx);
    }

    let differ = lsz != rsz || sha256_file(&le.abs_path)? != sha256_file(&re.abs_path)?;
    let mut text_note = "";
    if is_plist_resource_rel_path(rel) {
        match try_compare_plist_resource(rel, le, re, lsz, rsz, differ, ctx) {
            None => return Ok(()),
            Some(note) => text_note = note,
        }
    }

    if (rel == "Assets.car" || rel.ends_with("/Assets.car"))
        && differ
        && try_compare_assets_car(rel, le, re, lsz, rsz, ctx)
    {
        return Ok(());
    }

    ctx.counters.files_hashed += 1;
    if differ {
        let lh = sha256_file(&le.abs_path)?;
        let rh = sha256_file(&re.abs_path)?;
        let (category, kind_note) = match (l_macho, r_macho) {
            (true, false) => ("file_type", " (lhs is Mach-O, rhs is not)"),
            (false, true) => ("file_type", " (rhs is Mach-O, lhs is not)"),
            _ => ("content", text_note),
        };
        ctx.mismatches.push(ArchiveDiffMismatch {
            category: category.to_string(),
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

/// Match `<prefix><lang>.lproj/nlu.appintents/<32-lowercase-hex>.version` returning
/// `(dir, filename)` where `dir` is `<prefix><lang>.lproj/nlu.appintents`.
fn parse_appintents_nlu_version_path(rel: &str) -> Option<(&str, &str)> {
    let (dir, fname) = rel.rsplit_once('/')?;
    let hash = fname.strip_suffix(".version")?;
    if hash.len() != 32 || !hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let lproj_prefix = dir.strip_suffix("/nlu.appintents")?;
    let lproj_comp = lproj_prefix
        .rsplit_once('/')
        .map_or(lproj_prefix, |(_, tail)| tail);
    if !lproj_comp.ends_with(".lproj") || lproj_comp.len() <= ".lproj".len() {
        return None;
    }
    Some((dir, fname))
}

fn is_regular_file(entries: &BTreeMap<String, TreeEntryInfo>, rel: &str) -> bool {
    matches!(
        entries.get(rel).map(|e| &e.kind),
        Some(TreeNodeKind::RegularFile { .. })
    )
}

fn is_directory(entries: &BTreeMap<String, TreeEntryInfo>, rel: &str) -> bool {
    matches!(
        entries.get(rel).map(|e| &e.kind),
        Some(TreeNodeKind::Directory)
    )
}

/// Verify and normalize strictly scoped unpaired structural artifacts proven to come from
/// vanilla `xcodebuild` runtime behavior rather than real bundle divergence:
///
/// 1. `appintents_nlu_version_filename`: `<lang>.lproj/nlu.appintents/<32-hex>.version` files
///    whose MD5 filename varies across consecutive `xcodebuild` runs because `SiriSSUKit` emits
///    `root.ssu.yaml` with non-deterministic `Swift.Hasher` ordering. Paired per directory only
///    when BOTH sides have identical cardinality of unpaired regular `<32-hex>.version` files,
///    then verified for identical POSIX `+x` mode and byte-exact SHA-256 payload.
/// 2. `xcode_swiftpm_workspace_dir`: empty `<pkg>/.swiftpm` and `<pkg>/.swiftpm/xcode` dirs
///    created by `xcodebuild` in a copied local SwiftPM package folder when BOTH sides have
///    `<pkg>/Package.swift` as a regular file and `.swiftpm` contains zero files/symlinks or
///    unexpected subdirectories.
pub(super) fn normalize_unpaired_structural_artifacts(
    lhs_entries: &BTreeMap<String, TreeEntryInfo>,
    rhs_entries: &BTreeMap<String, TreeEntryInfo>,
    ctx: &mut DiffContext<'_>,
) -> Result<BTreeSet<String>> {
    let mut handled: BTreeSet<String> = BTreeSet::new();

    // 1. AppIntents NLU `<32-hex>.version` stamp files.
    let mut nlu_by_dir: BTreeMap<String, (Vec<String>, Vec<String>)> = BTreeMap::new();
    for (rel, info) in lhs_entries {
        if !rhs_entries.contains_key(rel)
            && matches!(info.kind, TreeNodeKind::RegularFile { .. })
            && let Some((dir, _)) = parse_appintents_nlu_version_path(rel)
        {
            nlu_by_dir
                .entry(dir.to_string())
                .or_default()
                .0
                .push(rel.clone());
        }
    }
    for (rel, info) in rhs_entries {
        if !lhs_entries.contains_key(rel)
            && matches!(info.kind, TreeNodeKind::RegularFile { .. })
            && let Some((dir, _)) = parse_appintents_nlu_version_path(rel)
        {
            nlu_by_dir
                .entry(dir.to_string())
                .or_default()
                .1
                .push(rel.clone());
        }
    }

    for (dir, (lhs_rels, rhs_rels)) in nlu_by_dir {
        if lhs_rels.is_empty() || lhs_rels.len() != rhs_rels.len() {
            // Cardinality mismatch: leave unpaired entries for the main loop to report as
            // structural `file_tree` mismatches.
            continue;
        }
        let mut lhs_items = Vec::with_capacity(lhs_rels.len());
        for rel in &lhs_rels {
            let info = &lhs_entries[rel];
            let TreeNodeKind::RegularFile { size, executable } = info.kind else {
                continue;
            };
            let sha = sha256_file(&info.abs_path)?;
            lhs_items.push((size, sha, executable, rel.clone()));
        }
        let mut rhs_items = Vec::with_capacity(rhs_rels.len());
        for rel in &rhs_rels {
            let info = &rhs_entries[rel];
            let TreeNodeKind::RegularFile { size, executable } = info.kind else {
                continue;
            };
            let sha = sha256_file(&info.abs_path)?;
            rhs_items.push((size, sha, executable, rel.clone()));
        }
        if lhs_items.len() != rhs_items.len() {
            continue;
        }
        lhs_items.sort();
        rhs_items.sort();

        // Normalize this directory ONLY when EVERY unpaired `.version` file pairs cleanly on
        // byte-exact SHA-256 payload AND POSIX `+x` mode. Any payload or mode divergence leaves
        // all unpaired files in this directory out of `handled` so the main loop reports them as
        // structural `file_tree` mismatches (`structurally_equivalent == false`).
        let all_match = lhs_items.iter().zip(rhs_items.iter()).all(
            |((lsz, lsha, lexec, _), (rsz, rsha, rexec, _))| {
                lsz == rsz && lsha == rsha && lexec == rexec
            },
        );
        if !all_match {
            continue;
        }

        for ((lsz, lsha, _lexec, lrel), (_rsz, _rsha, _rexec, rrel)) in
            lhs_items.into_iter().zip(rhs_items)
        {
            ctx.counters.files_hashed += 1;
            let l_fname = lrel.rsplit_once('/').map_or(lrel.as_str(), |(_, f)| f);
            let r_fname = rrel.rsplit_once('/').map_or(rrel.as_str(), |(_, f)| f);
            ctx.normalized.push(NormalizedDifference {
                kind: "appintents_nlu_version_filename".into(),
                path: format!("{dir}/*.version"),
                detail: format!(
                    "matched by per-directory cardinality, POSIX +x mode, and byte-exact payload: lhs={l_fname} vs rhs={r_fname} ({lsz}B, sha256={})",
                    short_hex(&lsha)
                ),
            });
            handled.insert(lrel);
            handled.insert(rrel);
        }
    }

    // 2. Empty `<pkg>/.swiftpm` and `<pkg>/.swiftpm/xcode` workspace dirs created by `xcodebuild`
    //    inside copied local SwiftPM package folders.
    for (side_label, only, other) in [
        ("lhs", lhs_entries, rhs_entries),
        ("rhs", rhs_entries, lhs_entries),
    ] {
        for (rel, info) in only {
            if other.contains_key(rel) || info.kind != TreeNodeKind::Directory {
                continue;
            }
            if let Some(pkg) = rel.strip_suffix("/.swiftpm")
                && !pkg.is_empty()
            {
                let manifest = format!("{pkg}/Package.swift");
                if !is_regular_file(lhs_entries, &manifest)
                    || !is_regular_file(rhs_entries, &manifest)
                {
                    continue;
                }
                let prefix = format!("{rel}/");
                let xcode_dir = format!("{rel}/xcode");
                let other_has_descendants = other.keys().any(|k| k.starts_with(&prefix));
                if other_has_descendants {
                    continue;
                }
                let mut only_descendants: Vec<&String> = Vec::new();
                let mut all_empty_xcode = true;
                for (k, v) in only {
                    if k.starts_with(&prefix) {
                        if k == &xcode_dir && v.kind == TreeNodeKind::Directory {
                            only_descendants.push(k);
                        } else {
                            all_empty_xcode = false;
                            break;
                        }
                    }
                }
                if !all_empty_xcode {
                    continue;
                }
                handled.insert(rel.clone());
                ctx.normalized.push(NormalizedDifference {
                    kind: "xcode_swiftpm_workspace_dir".into(),
                    path: rel.clone(),
                    detail: format!(
                        "{side_label}: empty Xcode SwiftPM workspace directory inside copied package '{pkg}'"
                    ),
                });
                for desc in only_descendants {
                    handled.insert(desc.clone());
                    ctx.normalized.push(NormalizedDifference {
                        kind: "xcode_swiftpm_workspace_dir".into(),
                        path: desc.clone(),
                        detail: format!(
                            "{side_label}: empty Xcode SwiftPM workspace directory inside copied package '{pkg}'"
                        ),
                    });
                }
            } else if let Some(pkg) = rel.strip_suffix("/.swiftpm/xcode")
                && !pkg.is_empty()
                && !handled.contains(rel)
            {
                let parent = format!("{pkg}/.swiftpm");
                let manifest = format!("{pkg}/Package.swift");
                let prefix = format!("{rel}/");
                if is_directory(lhs_entries, &parent)
                    && is_directory(rhs_entries, &parent)
                    && is_regular_file(lhs_entries, &manifest)
                    && is_regular_file(rhs_entries, &manifest)
                    && !only.keys().any(|k| k.starts_with(&prefix))
                    && !other.keys().any(|k| k.starts_with(&prefix))
                {
                    handled.insert(rel.clone());
                    ctx.normalized.push(NormalizedDifference {
                        kind: "xcode_swiftpm_workspace_dir".into(),
                        path: rel.clone(),
                        detail: format!(
                            "{side_label}: empty Xcode SwiftPM workspace directory inside copied package '{pkg}'"
                        ),
                    });
                }
            }
        }
    }

    Ok(handled)
}
