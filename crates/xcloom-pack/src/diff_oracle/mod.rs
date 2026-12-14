//! Structural and normalized-content archive diff oracle for `.xcarchive` and `.ipa` bundles.
//!
//! Compares file trees, POSIX `+x` bits, symlink targets, `Info.plist` dictionaries, Mach-O
//! architectures, `LC_BUILD_VERSION`, load commands, normalized Mach-O slice hashes, `.dSYM`
//! UUID pairing, provisioning profiles, `Assets.car` catalogs, and optional code signatures.

mod compare;
mod macho;

#[cfg(test)]
mod tests;

use self::compare::{
    compare_regular_files, diff_plists_with_normalization, discover_all_apps_and_extensions_under,
    normalize_unpaired_structural_artifacts, verify_and_extract_bundle_codesign, CompareCounters,
    DiffContext,
};
use self::macho::verify_archive_dsym_uuid_parity;
use crate::unzip::{unpack_zip_confined_impl, ZipUnpackMode, APPLE_DOUBLE_MAGIC};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

pub use crate::unzip::{
    unpack_ipa_confined, unpack_ipa_confined_with_limits, DEFAULT_MAX_IPA_ENTRIES,
    DIFF_MAX_IPA_SINGLE_ENTRY_BYTES, DIFF_MAX_IPA_TOTAL_UNPACK_BYTES, MAX_IPA_SINGLE_ENTRY_BYTES,
    MAX_IPA_TOTAL_UNPACK_BYTES,
};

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
    (
        "appintents_nlu_version_filename",
        "*.lproj/nlu.appintents/<32-hex>.version stamp filenames (MD5 of root.ssu.yaml, whose serialization order varies across xcodebuild runs due to Swift.Hasher; payload is typically a 1-byte version stamp), normalized only when every unpaired file in the directory matches by cardinality, POSIX +x mode, and byte-exact SHA-256 payload",
    ),
    (
        "xcode_swiftpm_workspace_dir",
        "empty <pkg>/.swiftpm and <pkg>/.swiftpm/xcode workspace directories created by xcodebuild inside a copied SwiftPM package folder when Package.swift exists on both sides and .swiftpm contains no files",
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
pub(super) enum TreeNodeKind {
    Directory,
    RegularFile { size: u64, executable: bool },
    Symlink { target: String },
}

#[derive(Debug, Clone)]
pub(super) struct TreeEntryInfo {
    pub(super) abs_path: PathBuf,
    pub(super) kind: TreeNodeKind,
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

fn verify_bundle_codesign_parity(
    lhs_root: &Path,
    rhs_root: &Path,
    ignore_set: &BTreeSet<&str>,
    mismatches: &mut Vec<ArchiveDiffMismatch>,
    normalized: &mut Vec<NormalizedDifference>,
) -> usize {
    let mut codesign_bundles_checked = 0usize;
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
                    (&rel_str, "codesign_entitlements"),
                    l_ent,
                    r_ent,
                    ignore_set,
                    &|_| "ignored_plist_key",
                    mismatches,
                    normalized,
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
    codesign_bundles_checked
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

    let mut counters = CompareCounters::default();
    {
        let mut ctx = DiffContext {
            is_xcarchive,
            ignore_set: &ignore_set,
            counters: &mut counters,
            mismatches: &mut mismatches,
            normalized: &mut normalized,
        };
        let handled_unpaired =
            normalize_unpaired_structural_artifacts(&lhs_entries, &rhs_entries, &mut ctx)?;
        for rel in all_rels {
            if handled_unpaired.contains(rel) {
                continue;
            }
            let (Some(le), Some(re)) = (lhs_entries.get(rel), rhs_entries.get(rel)) else {
                let detail = if lhs_entries.contains_key(rel) {
                    "present only in lhs"
                } else {
                    "present only in rhs"
                };
                ctx.mismatches.push(ArchiveDiffMismatch {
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
                        ctx.mismatches.push(ArchiveDiffMismatch {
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
                        ctx.mismatches.push(ArchiveDiffMismatch {
                            category: "file_mode".to_string(),
                            path: rel.to_string(),
                            detail: format!(
                                "POSIX +x mode mismatch: lhs_exec={lexec} vs rhs_exec={rexec}"
                            ),
                        });
                    }
                    compare_regular_files(rel, le, re, &mut ctx)?;
                }
                (lk, rk) => {
                    ctx.mismatches.push(ArchiveDiffMismatch {
                        category: "file_type".to_string(),
                        path: rel.to_string(),
                        detail: format!("entry kind differs: lhs={lk:?} vs rhs={rk:?}"),
                    });
                }
            }
        }
    }

    let mut dsyms_checked = 0usize;
    if is_xcarchive {
        let lc = verify_archive_dsym_uuid_parity("lhs", lhs_root, &mut mismatches)?;
        let rc = verify_archive_dsym_uuid_parity("rhs", rhs_root, &mut mismatches)?;
        dsyms_checked = lc + rc;
    }

    let codesign_bundles_checked = if opts.verify_codesign {
        verify_bundle_codesign_parity(
            lhs_root,
            rhs_root,
            &ignore_set,
            &mut mismatches,
            &mut normalized,
        )
    } else {
        0
    };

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
            ZipUnpackMode::DiffOracle,
        )
    };
    let lhs_links =
        unpack(lhs, &lhs_stage).with_context(|| format!("unpacking lhs IPA {}", lhs.display()))?;
    let rhs_links =
        unpack(rhs, &rhs_stage).with_context(|| format!("unpacking rhs IPA {}", rhs.display()))?;

    compare_expanded_trees(&lhs_stage, &rhs_stage, false, opts, &lhs_links, &rhs_links)
}
