//! Semantic 3-way merge engine and post-merge graph integrity verifier for Xcode `.pbxproj` files.

mod index;
mod integrity;
mod reconcile;
mod three_way;

pub use integrity::{
    verify_pbxproj_integrity, verify_pbxproj_integrity_detailed,
    verify_pbxproj_integrity_differential, IntegrityCheckResult,
};

use crate::pbxproj::{parse_pbxproj, PbxDocument, PbxParseError, PbxValue};
use index::{index_three_way, IndexedDoc, SemanticKey};
use reconcile::merge_pbxproj_core;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashSet};
use std::fmt;

/// Error returned when inputs cannot be parsed or post-merge graph integrity fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MergeError {
    Parse {
        side: &'static str,
        error: PbxParseError,
    },
    InvalidDocument {
        side: &'static str,
        message: String,
    },
    Integrity(Vec<IntegrityViolation>),
}

impl fmt::Display for MergeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse { side, error } => write!(f, "failed to parse {side} pbxproj: {error}"),
            Self::InvalidDocument { side, message } => {
                write!(f, "invalid {side} pbxproj structure: {message}")
            }
            Self::Integrity(violations) => {
                write!(
                    f,
                    "post-merge pbxproj graph integrity failed ({} violation(s)): {}",
                    violations.len(),
                    violations
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join("; ")
                )
            }
        }
    }
}

impl std::error::Error for MergeError {}

/// Outcome of a 3-way `.pbxproj` semantic merge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MergeOutcome {
    Clean(MergeResult),
    Conflict(Vec<SemanticConflict>),
}

impl MergeOutcome {
    pub fn is_clean(&self) -> bool {
        matches!(self, Self::Clean(_))
    }

    pub fn is_conflict(&self) -> bool {
        matches!(self, Self::Conflict(_))
    }

    pub fn into_clean(self) -> Option<MergeResult> {
        match self {
            Self::Clean(r) => Some(r),
            Self::Conflict(_) => None,
        }
    }

    pub fn conflicts(&self) -> &[SemanticConflict] {
        match self {
            Self::Clean(_) => &[],
            Self::Conflict(c) => c.as_slice(),
        }
    }
}

/// Result of a clean semantic `.pbxproj` merge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeResult {
    pub content: String,
    pub document: PbxDocument,
    pub stats: MergeStats,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Summary statistics from a semantic `.pbxproj` merge.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeStats {
    pub objects_total: usize,
    pub objects_added: usize,
    pub objects_deduplicated: usize,
    pub objects_deleted: usize,
}

/// Kind of semantic merge conflict detected during 3-way `.pbxproj` merging.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ConflictKind {
    BuildSettingDivergence,
    ScalarFieldDivergence,
    OrderedListConflict,
    DeleteVsModify,
    DeleteVsReference,
    DuplicateAddDivergence,
    TopLevelDivergence,
}

/// Structured conflict reported when two branches diverge semantically.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SemanticConflict {
    pub kind: ConflictKind,
    pub subject: String,
    pub field: Option<String>,
    pub base_value: Option<String>,
    pub ours_value: Option<String>,
    pub theirs_value: Option<String>,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ours_object_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub theirs_object_id: Option<String>,
}

impl fmt::Display for SemanticConflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.field {
            Some(field) => write!(
                f,
                "{:?} on {} [{}]: {}",
                self.kind, self.subject, field, self.description
            ),
            None => write!(
                f,
                "{:?} on {}: {}",
                self.kind, self.subject, self.description
            ),
        }
    }
}

/// Structural integrity violation detected by `verify_pbxproj_integrity`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum IntegrityViolation {
    MissingRootObject,
    RootObjectNotFound {
        root_id: String,
    },
    RootObjectWrongIsa {
        root_id: String,
        found_isa: String,
    },
    MissingObjectsDict,
    DuplicateObjectId {
        id: String,
    },
    MissingIsa {
        id: String,
    },
    DanglingReference {
        from_id: String,
        from_isa: String,
        field: String,
        target_id: String,
    },
    GroupCycle {
        cycle: Vec<String>,
    },
    UnreachableObject {
        id: String,
        isa: String,
    },
    UnparentedBuildFileRef {
        build_phase_id: String,
        build_file_id: String,
        file_ref_id: String,
    },
    MissingRequiredReference {
        id: String,
        isa: String,
        requirement: String,
    },
}

impl fmt::Display for IntegrityViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingRootObject => write!(f, "missing top-level rootObject"),
            Self::RootObjectNotFound { root_id } => {
                write!(f, "rootObject `{root_id}` not found in objects")
            }
            Self::RootObjectWrongIsa { root_id, found_isa } => {
                write!(
                    f,
                    "rootObject `{root_id}` has isa `{found_isa}`, expected `PBXProject`"
                )
            }
            Self::MissingObjectsDict => write!(f, "missing top-level objects dictionary"),
            Self::DuplicateObjectId { id } => write!(f, "duplicate object id `{id}` in objects"),
            Self::MissingIsa { id } => write!(f, "object `{id}` is missing `isa` field"),
            Self::DanglingReference {
                from_id,
                from_isa,
                field,
                target_id,
            } => write!(
                f,
                "dangling reference from {from_isa} `{from_id}`.{field} -> `{target_id}`"
            ),
            Self::GroupCycle { cycle } => {
                write!(f, "PBXGroup cycle detected: {}", cycle.join(" -> "))
            }
            Self::UnreachableObject { id, isa } => {
                write!(
                    f,
                    "unreachable object {isa} `{id}` is not reachable from rootObject"
                )
            }
            Self::UnparentedBuildFileRef {
                build_phase_id,
                build_file_id,
                file_ref_id,
            } => write!(
                f,
                "PBXBuildFile `{build_file_id}` in build phase `{build_phase_id}` references fileRef `{file_ref_id}` with no parent group or synchronized folder"
            ),
            Self::MissingRequiredReference {
                id,
                isa,
                requirement,
            } => write!(f, "{isa} `{id}` violates required reference: {requirement}"),
        }
    }
}

/// Normalizes a relative project/file path by unifying slashes and resolving `.` / `..`.
pub fn normalize_path(raw: &str) -> String {
    let unified = raw.trim().replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for seg in unified.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                if let Some(&last) = parts.last()
                    && last != ".."
                {
                    parts.pop();
                    continue;
                }
                parts.push("..");
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

/// Normalizes a SwiftPM repository URL for semantic matching across SCP/HTTPS/trailing `.git`.
pub fn normalize_repo_url(raw: &str) -> String {
    let trimmed = raw.trim();
    let converted = if !trimmed.contains("://") {
        if let Some(rest) = trimmed.strip_prefix("git@") {
            if let Some((host, path)) = rest.split_once(':') {
                format!("https://{host}/{}", path.trim_start_matches('/'))
            } else {
                trimmed.to_string()
            }
        } else {
            trimmed.to_string()
        }
    } else {
        trimmed.to_string()
    };

    let mut norm = converted.trim_end_matches('/').to_ascii_lowercase();
    if let Some(stripped) = norm.strip_suffix(".git") {
        norm = stripped.trim_end_matches('/').to_string();
    }
    norm
}

/// Derives a deterministic 24-character uppercase hexadecimal Xcode object ID from a canonical key.
pub fn deterministic_pbx_id(canonical_key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-merge:pbx-id:v1:");
    hasher.update(canonical_key.as_bytes());
    let digest = hasher.finalize();
    hex::encode_upper(&digest[..12])
}

pub(super) fn allocate_deterministic_id(canonical_key: &str, used: &mut HashSet<String>) -> String {
    let base = deterministic_pbx_id(canonical_key);
    if used.insert(base.clone()) {
        return base;
    }
    let mut suffix = 1u64;
    loop {
        let candidate = deterministic_pbx_id(&format!("{canonical_key}#{suffix}"));
        if used.insert(candidate.clone()) {
            return candidate;
        }
        suffix += 1;
    }
}

pub(super) fn join_segments(prefix: &str, child: &str) -> String {
    match (prefix.is_empty(), child.is_empty()) {
        (true, true) => String::new(),
        (true, false) => normalize_path(child),
        (false, true) => normalize_path(prefix),
        (false, false) => normalize_path(&format!("{prefix}/{child}")),
    }
}

/// Details recorded when one conflict side could not pass strengthened `verify_pbxproj_integrity`
/// after auto-merging the other branch's clean changes and therefore fell back to that branch's
/// verbatim original file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictSideFallback {
    /// `"ours"` or `"theirs"`
    pub side: String,
    /// Parse or structural integrity violation reason that triggered the fallback.
    pub reason: String,
    /// Item-by-item list of clean (non-conflicting) changes from the OTHER branch that will be
    /// dropped if the user chooses this fallback side.
    pub dropped_other_side_changes: Vec<String>,
}

/// Complete, referentially self-consistent `.pbxproj` documents representing both conflict
/// resolutions (`ours`-wins and `theirs`-wins) with all non-conflicting edits from both sides
/// merged in where verified, or explicit per-side fallback with enumerated dropped changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictResolutionPair {
    pub ours_resolved: String,
    pub theirs_resolved: String,
    pub ours_fallback: Option<ConflictSideFallback>,
    pub theirs_fallback: Option<ConflictSideFallback>,
    pub ours_pruned: Vec<String>,
    pub theirs_pruned: Vec<String>,
    pub ours_revived: Vec<String>,
    pub theirs_revived: Vec<String>,
}

#[derive(Debug, Default)]
pub(super) struct SideMergeAnnotations {
    pub(super) pruned: Vec<String>,
    pub(super) revived: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ConflictPreference {
    Report,
    PreferOurs,
    PreferTheirs,
}

/// Performs a semantic 3-way merge of OpenStep `.pbxproj` documents (`base`, `ours`, `theirs`).
///
/// Objects are matched by semantic identity rather than random 24-hex IDs. Concurrent disjoint
/// additions merge cleanly; concurrent duplicate additions of the same path deduplicate into one
/// deterministic SHA-256 24-hex uppercase ID; delete-vs-modify and divergent scalar edits report
/// structured `SemanticConflict` items; every clean result passes `verify_pbxproj_integrity`.
pub fn merge_pbxproj_3way(
    base: &str,
    ours: &str,
    theirs: &str,
) -> Result<MergeOutcome, MergeError> {
    merge_pbxproj_core(base, ours, theirs, ConflictPreference::Report).map(|(outcome, _)| outcome)
}

/// Enumerates clean (non-conflicting) changes made on `branch_idx` relative to `base_idx` that
/// were not touched differently on `other_idx`. Used to list dropped changes item-by-item whenever
/// one conflict side must fall back to its verbatim original file.
fn enumerate_clean_changes_for_branch(
    base_idx: &IndexedDoc,
    branch_idx: &IndexedDoc,
    other_idx: &IndexedDoc,
) -> Vec<String> {
    let mut changes: Vec<String> = Vec::new();

    // Top-level metadata keys cleanly changed only on `branch_idx`.
    let mut top_keys: BTreeSet<&String> = BTreeSet::new();
    top_keys.extend(base_idx.top_level.keys());
    top_keys.extend(branch_idx.top_level.keys());
    for k in top_keys {
        let bv = base_idx.top_level.get(k);
        let br = branch_idx.top_level.get(k);
        let ov = other_idx.top_level.get(k);
        let eq = |a: Option<&PbxValue>, b: Option<&PbxValue>| match (a, b) {
            (None, None) => true,
            (Some(x), Some(y)) => x.structurally_eq(y),
            _ => false,
        };
        if !eq(br, bv) && eq(ov, bv) {
            changes.push(format!("modified top-level `{k}`"));
        }
    }

    // Object-level additions, deletions, and clean modifications only on `branch_idx`.
    let mut all_keys: BTreeSet<&SemanticKey> = BTreeSet::new();
    all_keys.extend(base_idx.objects.keys());
    all_keys.extend(branch_idx.objects.keys());
    for key in all_keys {
        let b = base_idx.objects.get(key);
        let br = branch_idx.objects.get(key);
        let o = other_idx.objects.get(key);
        match (b, br, o) {
            (None, Some(_), None) => {
                let id_tag = branch_idx
                    .key_to_raw_id
                    .get(key)
                    .map(|id| format!(" [id={id}]"))
                    .unwrap_or_default();
                changes.push(format!("added {}{}", key.canonical(), id_tag));
            }
            (Some(bo), None, Some(oo)) if bo == oo => {
                let id_tag = base_idx
                    .key_to_raw_id
                    .get(key)
                    .map(|id| format!(" [id={id}]"))
                    .unwrap_or_default();
                changes.push(format!("deleted {}{}", key.canonical(), id_tag));
            }
            (Some(bo), Some(bro), Some(oo)) if bro != bo && oo == bo => {
                let id_tag = branch_idx
                    .key_to_raw_id
                    .get(key)
                    .map(|id| format!(" [id={id}]"))
                    .unwrap_or_default();
                let mut fkeys: BTreeSet<&String> = BTreeSet::new();
                fkeys.extend(bo.fields.keys());
                fkeys.extend(bro.fields.keys());
                let changed_fields: Vec<&str> = fkeys
                    .into_iter()
                    .filter(|fk| bo.fields.get(*fk) != bro.fields.get(*fk))
                    .map(String::as_str)
                    .collect();
                if changed_fields.is_empty() {
                    changes.push(format!("modified {}{}", key.canonical(), id_tag));
                } else {
                    changes.push(format!(
                        "modified {}{} ({})",
                        key.canonical(),
                        id_tag,
                        changed_fields.join(", ")
                    ));
                }
            }
            _ => {}
        }
    }

    changes
}

fn verify_serialized_pbxproj_differential(
    text: &str,
    inputs: &[&PbxDocument],
) -> Result<(), String> {
    let doc = parse_pbxproj(text).map_err(|e| format!("parse error: {e}"))?;
    verify_pbxproj_integrity_differential(&doc, inputs)
        .map(|_| ())
        .map_err(|violations| {
            let msgs: Vec<String> = violations.iter().map(ToString::to_string).collect();
            format!(
                "integrity check failed ({} violation(s)): {}",
                msgs.len(),
                msgs.join("; ")
            )
        })
}

/// Produces two complete, `verify_pbxproj_integrity`-verified `.pbxproj` documents for a
/// conflicted 3-way merge:
/// - `ours_resolved`: all non-conflicting changes from BOTH `ours` and `theirs` merged in,
///   choosing `ours` only on conflicted objects/fields/lists/deletions (keeping `ours` original IDs).
/// - `theirs_resolved`: all non-conflicting changes from BOTH `ours` and `theirs` merged in,
///   choosing `theirs` only on conflicted objects/fields/lists/deletions (keeping `theirs` original IDs).
///
/// Each side is validated independently through `parse_pbxproj` and differential
/// `verify_pbxproj_integrity_differential` (flagging only violations not already present in
/// `base`, `ours`, or `theirs`). If a side fails validation, ONLY that side falls back to its
/// verbatim branch file and populates `ours_fallback` / `theirs_fallback` enumerating every clean
/// change from the other side that would be dropped if the user selects it.
pub fn resolve_pbxproj_conflict_sides(
    base: &str,
    ours: &str,
    theirs: &str,
) -> Result<ConflictResolutionPair, MergeError> {
    let base_doc = parse_pbxproj(base).map_err(|error| MergeError::Parse {
        side: "base",
        error,
    })?;
    let ours_doc = parse_pbxproj(ours).map_err(|error| MergeError::Parse {
        side: "ours",
        error,
    })?;
    let theirs_doc = parse_pbxproj(theirs).map_err(|error| MergeError::Parse {
        side: "theirs",
        error,
    })?;

    let (base_idx, ours_idx, theirs_idx) = index_three_way(&base_doc, &ours_doc, &theirs_doc)?;

    let input_docs = [&base_doc, &ours_doc, &theirs_doc];
    let theirs_clean_changes =
        enumerate_clean_changes_for_branch(&base_idx, &theirs_idx, &ours_idx);
    let ours_clean_changes = enumerate_clean_changes_for_branch(&base_idx, &ours_idx, &theirs_idx);

    let (ours_resolved, ours_fallback, ours_pruned, ours_revived) =
        match merge_pbxproj_core(base, ours, theirs, ConflictPreference::PreferOurs) {
            Ok((MergeOutcome::Clean(res), notes)) => {
                match verify_serialized_pbxproj_differential(&res.content, &input_docs) {
                    Ok(()) => (res.content, None, notes.pruned, notes.revived),
                    Err(reason) => (
                        ours.to_string(),
                        Some(ConflictSideFallback {
                            side: "ours".to_string(),
                            reason,
                            dropped_other_side_changes: theirs_clean_changes,
                        }),
                        Vec::new(),
                        Vec::new(),
                    ),
                }
            }
            Ok((MergeOutcome::Conflict(_), _)) => (
                ours.to_string(),
                Some(ConflictSideFallback {
                    side: "ours".to_string(),
                    reason: "unresolved semantic conflict while constructing ours side".to_string(),
                    dropped_other_side_changes: theirs_clean_changes,
                }),
                Vec::new(),
                Vec::new(),
            ),
            Err(err) => (
                ours.to_string(),
                Some(ConflictSideFallback {
                    side: "ours".to_string(),
                    reason: err.to_string(),
                    dropped_other_side_changes: theirs_clean_changes,
                }),
                Vec::new(),
                Vec::new(),
            ),
        };

    let (theirs_resolved, theirs_fallback, theirs_pruned, theirs_revived) =
        match merge_pbxproj_core(base, ours, theirs, ConflictPreference::PreferTheirs) {
            Ok((MergeOutcome::Clean(res), notes)) => {
                match verify_serialized_pbxproj_differential(&res.content, &input_docs) {
                    Ok(()) => (res.content, None, notes.pruned, notes.revived),
                    Err(reason) => (
                        theirs.to_string(),
                        Some(ConflictSideFallback {
                            side: "theirs".to_string(),
                            reason,
                            dropped_other_side_changes: ours_clean_changes,
                        }),
                        Vec::new(),
                        Vec::new(),
                    ),
                }
            }
            Ok((MergeOutcome::Conflict(_), _)) => (
                theirs.to_string(),
                Some(ConflictSideFallback {
                    side: "theirs".to_string(),
                    reason: "unresolved semantic conflict while constructing theirs side"
                        .to_string(),
                    dropped_other_side_changes: ours_clean_changes,
                }),
                Vec::new(),
                Vec::new(),
            ),
            Err(err) => (
                theirs.to_string(),
                Some(ConflictSideFallback {
                    side: "theirs".to_string(),
                    reason: err.to_string(),
                    dropped_other_side_changes: ours_clean_changes,
                }),
                Vec::new(),
                Vec::new(),
            ),
        };

    Ok(ConflictResolutionPair {
        ours_resolved,
        theirs_resolved,
        ours_fallback,
        theirs_fallback,
        ours_pruned,
        theirs_pruned,
        ours_revived,
        theirs_revived,
    })
}
