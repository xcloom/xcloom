//! Semantic identity model, PBX schema classification, and `.pbxproj` document indexing.

use super::{join_segments, normalize_path, normalize_repo_url, MergeError};
use crate::pbxproj::{DictEntry, PbxDocument, PbxValue};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum ConfigOwner {
    Project,
    Target(String),
    Orphan(String),
}

impl ConfigOwner {
    fn canonical(&self) -> String {
        match self {
            Self::Project => "project".to_string(),
            Self::Target(t) => format!("target:{t}"),
            Self::Orphan(id) => format!("orphan:{id}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum SemanticKey {
    Project,
    MainGroup,
    Target {
        isa: String,
        name: String,
    },
    ConfigurationList {
        owner: ConfigOwner,
    },
    BuildConfiguration {
        owner: ConfigOwner,
        config_name: String,
    },
    Group {
        isa: String,
        group_hierarchy_path: String,
        normalized_path: String,
    },
    FileReference {
        group_hierarchy_path: String,
        normalized_path: String,
    },
    BuildPhase {
        target_name: String,
        phase_isa: String,
        disambiguator: String,
    },
    BuildFile {
        target_name: String,
        phase_isa: String,
        normalized_path: String,
    },
    RemoteSwiftPackageReference {
        normalized_repo_url: String,
    },
    LocalSwiftPackageReference {
        normalized_path: String,
    },
    SwiftPackageProductDependency {
        target_name: String,
        normalized_repo_url: String,
        product_name: String,
    },
    TargetDependency {
        owner_target: String,
        dep_name: String,
    },
    ContainerItemProxy {
        owner_target: String,
        dep_name: String,
    },
    Raw {
        isa: String,
        id: String,
    },
    /// Preserves a pre-existing dangling ID inside a `RefList` or `TargetAttributes` map so the
    /// container still merges semantically instead of downgrading to an opaque scalar array/dict.
    Dangling(String),
}

impl SemanticKey {
    pub(super) fn canonical(&self) -> String {
        match self {
            Self::Project => "PBXProject::root".to_string(),
            Self::MainGroup => "PBXGroup::mainGroup".to_string(),
            Self::Target { isa, name } => format!("{isa}::{name}"),
            Self::ConfigurationList { owner } => {
                format!("XCConfigurationList::{}", owner.canonical())
            }
            Self::BuildConfiguration { owner, config_name } => {
                format!("XCBuildConfiguration::{}::{config_name}", owner.canonical())
            }
            Self::Group {
                isa,
                group_hierarchy_path,
                normalized_path,
            } => format!("{isa}::{group_hierarchy_path}::{normalized_path}"),
            Self::FileReference {
                group_hierarchy_path,
                normalized_path,
            } => format!("PBXFileReference::{group_hierarchy_path}::{normalized_path}"),
            Self::BuildPhase {
                target_name,
                phase_isa,
                disambiguator,
            } => {
                if disambiguator.is_empty() {
                    format!("{phase_isa}::{target_name}")
                } else {
                    format!("{phase_isa}::{target_name}::{disambiguator}")
                }
            }
            Self::BuildFile {
                target_name,
                phase_isa,
                normalized_path,
            } => format!("PBXBuildFile::{target_name}::{phase_isa}::{normalized_path}"),
            Self::RemoteSwiftPackageReference {
                normalized_repo_url,
            } => format!("XCRemoteSwiftPackageReference::{normalized_repo_url}"),
            Self::LocalSwiftPackageReference { normalized_path } => {
                format!("XCLocalSwiftPackageReference::{normalized_path}")
            }
            Self::SwiftPackageProductDependency {
                target_name,
                normalized_repo_url,
                product_name,
            } => format!(
                "XCSwiftPackageProductDependency::{target_name}::{normalized_repo_url}::{product_name}"
            ),
            Self::TargetDependency {
                owner_target,
                dep_name,
            } => format!("PBXTargetDependency::{owner_target}::{dep_name}"),
            Self::ContainerItemProxy {
                owner_target,
                dep_name,
            } => format!("PBXContainerItemProxy::{owner_target}::{dep_name}"),
            Self::Raw { isa, id } => format!("{isa}::raw::{id}"),
            Self::Dangling(id) => format!("Dangling::{id}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SemanticValue {
    Scalar(String),
    Data(Vec<u8>),
    Ref(SemanticKey),
    RefList(Vec<SemanticKey>),
    Array(Vec<SemanticValue>),
    Dict(BTreeMap<String, SemanticValue>),
    TargetAttributes(BTreeMap<SemanticKey, SemanticValue>),
}

impl SemanticValue {
    pub(super) fn display_summary(&self) -> String {
        match self {
            Self::Scalar(s) => s.clone(),
            Self::Data(d) => format!("<{} bytes>", d.len()),
            Self::Ref(k) => k.canonical(),
            Self::RefList(list) => format!(
                "[{}]",
                list.iter()
                    .map(SemanticKey::canonical)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Self::Array(items) => format!(
                "[{}]",
                items
                    .iter()
                    .map(Self::display_summary)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Self::Dict(map) => format!(
                "{{{}}}",
                map.iter()
                    .map(|(k, v)| format!("{k}={}", v.display_summary()))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Self::TargetAttributes(map) => format!(
                "{{{}}}",
                map.iter()
                    .map(|(k, v)| format!("{}={}", k.canonical(), v.display_summary()))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }
    }

    pub(super) fn collect_refs(&self, out: &mut BTreeSet<SemanticKey>) {
        match self {
            Self::Ref(k) => {
                if !matches!(k, SemanticKey::Dangling(_)) {
                    out.insert(k.clone());
                }
            }
            Self::RefList(list) => {
                for k in list {
                    if !matches!(k, SemanticKey::Dangling(_)) {
                        out.insert(k.clone());
                    }
                }
            }
            Self::Array(items) => {
                for item in items {
                    item.collect_refs(out);
                }
            }
            Self::Dict(map) => {
                for val in map.values() {
                    val.collect_refs(out);
                }
            }
            Self::TargetAttributes(map) => {
                for (k, v) in map {
                    if !matches!(k, SemanticKey::Dangling(_)) {
                        out.insert(k.clone());
                    }
                    v.collect_refs(out);
                }
            }
            Self::Scalar(_) | Self::Data(_) => {}
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SemanticObject {
    pub(super) isa: String,
    pub(super) fields: BTreeMap<String, SemanticValue>,
}

impl SemanticObject {
    pub(super) fn collect_refs(&self, out: &mut BTreeSet<SemanticKey>) {
        for v in self.fields.values() {
            v.collect_refs(out);
        }
    }

    pub(super) fn display_summary(&self) -> String {
        SemanticValue::Dict(self.fields.clone()).display_summary()
    }
}

pub(super) struct IndexedDoc {
    pub(super) header: Option<String>,
    pub(super) top_level: BTreeMap<String, PbxValue>,
    pub(super) objects: BTreeMap<SemanticKey, SemanticObject>,
    pub(super) key_to_raw_id: BTreeMap<SemanticKey, String>,
}

struct RawDocKeys {
    id_to_key: HashMap<String, SemanticKey>,
    id_to_isa: HashMap<String, String>,
    id_to_identity_sig: HashMap<String, String>,
    target_name_by_id: HashMap<String, (String, String)>,
    effective_path_by_id: HashMap<String, String>,
    unnamed_phase_ids: HashSet<String>,
    all_phase_ids: HashSet<String>,
    unnamed_scripts_by_target: HashMap<(String, String), Vec<String>>,
}

struct BaseKeyHints<'a> {
    unnamed_phase_ids: &'a HashSet<String>,
    all_phase_ids: &'a HashSet<String>,
    unnamed_scripts_by_target: &'a HashMap<(String, String), Vec<String>>,
    target_name_by_id: &'a HashMap<String, (String, String)>,
    effective_path_by_id: &'a HashMap<String, String>,
    id_to_identity_sig: &'a HashMap<String, String>,
}

pub(super) fn index_three_way(
    base_doc: &PbxDocument,
    ours_doc: &PbxDocument,
    theirs_doc: &PbxDocument,
) -> Result<(IndexedDoc, IndexedDoc, IndexedDoc), MergeError> {
    let base_keys = compute_doc_keys(base_doc, "base", None)?;
    let hints = BaseKeyHints {
        unnamed_phase_ids: &base_keys.unnamed_phase_ids,
        all_phase_ids: &base_keys.all_phase_ids,
        unnamed_scripts_by_target: &base_keys.unnamed_scripts_by_target,
        target_name_by_id: &base_keys.target_name_by_id,
        effective_path_by_id: &base_keys.effective_path_by_id,
        id_to_identity_sig: &base_keys.id_to_identity_sig,
    };
    let mut ours_keys = compute_doc_keys(ours_doc, "ours", Some(&hints))?;
    let mut theirs_keys = compute_doc_keys(theirs_doc, "theirs", Some(&hints))?;
    reconcile_branch_keys(&base_keys, &mut ours_keys, &mut theirs_keys);

    let base_idx = lift_indexed_document(base_doc, "base", &base_keys)?;
    let ours_idx = lift_indexed_document(ours_doc, "ours", &ours_keys)?;
    let theirs_idx = lift_indexed_document(theirs_doc, "theirs", &theirs_keys)?;
    Ok((base_idx, ours_idx, theirs_idx))
}

fn key_specificity_rank(key: &SemanticKey) -> u8 {
    match key {
        SemanticKey::Raw { .. } | SemanticKey::Dangling(_) => 0,
        SemanticKey::FileReference {
            group_hierarchy_path,
            ..
        } if group_hierarchy_path == "<orphan>" => 1,
        SemanticKey::ConfigurationList {
            owner: ConfigOwner::Orphan(_),
        }
        | SemanticKey::BuildConfiguration {
            owner: ConfigOwner::Orphan(_),
            ..
        } => 1,
        SemanticKey::SwiftPackageProductDependency { target_name, .. }
            if target_name == "<global>" =>
        {
            1
        }
        _ => 2,
    }
}

/// Reconciles raw-ID-to-SemanticKey mappings across `(base, ours, theirs)` before lifting:
/// 1. Any object whose `(raw_id, isa)` existed in `base` retains its `base` `SemanticKey` when
///    that key is not already claimed by another object on the branch (e.g. moved across
///    `PBXGroup`s or renamed `PBXNativeTarget`/`PBXGroup`/`PBXFileReference`), eliminating false
///    `DeleteVsModify`/`DeleteVsReference` conflicts without breaking ID-swap cases.
/// 2. Any newly-added object (not in `base`) that shares the exact same `(raw_id, isa)` and
///    object identity signature on both `ours` and `theirs` — where one side attached it to a
///    group/build-phase and the other left it unattached (`<orphan>`/`Raw`) — unifies
///    commutatively to the attached `SemanticKey` so it never duplicates into an unreachable
///    orphan, while genuinely distinct new files that collide on a hand-crafted 24-hex ID keep
///    separate semantic keys and receive collision-free deterministic IDs.
fn reconcile_branch_keys(
    base_keys: &RawDocKeys,
    ours_keys: &mut RawDocKeys,
    theirs_keys: &mut RawDocKeys,
) {
    // 1. Anchor pre-existing base (raw_id, isa) objects to their base SemanticKey unless another
    //    object on the branch already legitimately holds that base key.
    let mut base_ids: Vec<&String> = base_keys.id_to_key.keys().collect();
    base_ids.sort();

    for branch in [&mut *ours_keys, &mut *theirs_keys] {
        let mut key_to_id: HashMap<SemanticKey, String> = branch
            .id_to_key
            .iter()
            .map(|(id, k)| (k.clone(), id.clone()))
            .collect();

        for raw_id in &base_ids {
            let Some(base_isa) = base_keys.id_to_isa.get(*raw_id) else {
                continue;
            };
            if branch.id_to_isa.get(*raw_id) != Some(base_isa) {
                continue;
            }
            let base_key = &base_keys.id_to_key[*raw_id];
            if branch.id_to_key.get(*raw_id) == Some(base_key) {
                continue;
            }
            if key_to_id.contains_key(base_key) {
                continue;
            }
            if let Some(old_key) = branch.id_to_key.insert((*raw_id).clone(), base_key.clone())
                && key_to_id.get(&old_key) == Some(*raw_id)
            {
                key_to_id.remove(&old_key);
            }
            key_to_id.insert(base_key.clone(), (*raw_id).clone());
        }
    }

    // 2. Commutatively unify newly-added objects that share the exact same (raw_id, isa) and
    //    identity signature across `ours` and `theirs` when one side is attached and the other is
    //    an unattached orphan/Raw.
    let mut shared_new_ids: Vec<String> = ours_keys
        .id_to_key
        .keys()
        .filter(|id| {
            !base_keys.id_to_key.contains_key(*id)
                && theirs_keys.id_to_key.contains_key(*id)
                && ours_keys.id_to_isa.get(*id) == theirs_keys.id_to_isa.get(*id)
                && ours_keys.id_to_identity_sig.get(*id) == theirs_keys.id_to_identity_sig.get(*id)
        })
        .cloned()
        .collect();
    shared_new_ids.sort();

    let mut ours_key_to_id: HashMap<SemanticKey, String> = ours_keys
        .id_to_key
        .iter()
        .map(|(id, k)| (k.clone(), id.clone()))
        .collect();
    let mut theirs_key_to_id: HashMap<SemanticKey, String> = theirs_keys
        .id_to_key
        .iter()
        .map(|(id, k)| (k.clone(), id.clone()))
        .collect();

    for raw_id in shared_new_ids {
        let ko = ours_keys.id_to_key[&raw_id].clone();
        let kt = theirs_keys.id_to_key[&raw_id].clone();
        if ko == kt {
            continue;
        }
        let ro = key_specificity_rank(&ko);
        let rt = key_specificity_rank(&kt);
        // Only unify when at least one side is orphan/Raw (rank < 2) and the other is strictly
        // more specific; two distinct attached semantic keys (both rank == 2) are different
        // placements or colliding IDs and must stay distinct.
        if ro == rt || (ro >= 2 && rt >= 2) {
            continue;
        }
        let preferred = if ro > rt { ko.clone() } else { kt.clone() };
        let ours_conflict = ours_key_to_id
            .get(&preferred)
            .is_some_and(|holder| holder != &raw_id);
        let theirs_conflict = theirs_key_to_id
            .get(&preferred)
            .is_some_and(|holder| holder != &raw_id);
        if ours_conflict || theirs_conflict {
            continue;
        }

        ours_key_to_id.remove(&ko);
        theirs_key_to_id.remove(&kt);
        ours_keys
            .id_to_key
            .insert(raw_id.clone(), preferred.clone());
        theirs_keys
            .id_to_key
            .insert(raw_id.clone(), preferred.clone());
        ours_key_to_id.insert(preferred.clone(), raw_id.clone());
        theirs_key_to_id.insert(preferred, raw_id);
    }
}

fn object_identity_signature(isa: &str, val: &PbxValue) -> String {
    match isa {
        "PBXFileReference"
        | "PBXGroup"
        | "PBXVariantGroup"
        | "XCVersionGroup"
        | "PBXFileSystemSynchronizedRootGroup"
        | "PBXFileSystemSynchronizedGroup" => {
            let p = val.get_str("path").map(normalize_path).unwrap_or_default();
            let n = val.get_str("name").map(normalize_path).unwrap_or_default();
            format!("{isa}:p={p}:n={n}")
        }
        "PBXBuildFile" => {
            let fr = val.get_str("fileRef").unwrap_or("");
            let pr = val.get_str("productRef").unwrap_or("");
            format!("{isa}:fr={fr}:pr={pr}")
        }
        _ => {
            let mut hasher = Sha256::new();
            hasher.update(isa.as_bytes());
            hash_pbx_value(&mut hasher, val);
            hex::encode_upper(&hasher.finalize()[..8])
        }
    }
}

fn hash_pbx_value(hasher: &mut Sha256, value: &PbxValue) {
    match value {
        PbxValue::String(s) => {
            hasher.update(b"S:");
            hasher.update((s.len() as u64).to_le_bytes());
            hasher.update(s.as_bytes());
        }
        PbxValue::Data(d) => {
            hasher.update(b"D:");
            hasher.update((d.len() as u64).to_le_bytes());
            hasher.update(d);
        }
        PbxValue::Array(items) => {
            hasher.update(b"A:");
            hasher.update((items.len() as u64).to_le_bytes());
            for item in items {
                hash_pbx_value(hasher, &item.value);
            }
        }
        PbxValue::Dict(entries) => {
            let mut sorted: Vec<&DictEntry> = entries.iter().collect();
            sorted.sort_by(|a, b| a.key.cmp(&b.key));
            hasher.update(b"M:");
            hasher.update((sorted.len() as u64).to_le_bytes());
            for entry in sorted {
                hasher.update((entry.key.len() as u64).to_le_bytes());
                hasher.update(entry.key.as_bytes());
                hash_pbx_value(hasher, &entry.value);
            }
        }
    }
}

/// Content fingerprint for a newly added unnamed `PBXShellScriptBuildPhase` so concurrent branches
/// adding the exact same unnamed script (same shell/script/inputs/outputs/flags) deduplicate into
/// one phase rather than conflicting or running the script twice.
fn unnamed_shell_script_fingerprint(phase_val: &PbxValue) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-merge:unnamed-shell-script:v1:");
    if let Some(entries) = phase_val.as_dict() {
        let mut relevant: Vec<&DictEntry> = entries
            .iter()
            .filter(|e| !matches!(e.key.as_str(), "isa" | "name" | "files"))
            .filter(|e| !matches!(&e.value, PbxValue::Array(items) if items.is_empty()))
            .collect();
        relevant.sort_by(|a, b| a.key.cmp(&b.key));
        for entry in relevant {
            hasher.update((entry.key.len() as u64).to_le_bytes());
            hasher.update(entry.key.as_bytes());
            hash_pbx_value(&mut hasher, &entry.value);
        }
    }
    let digest = hasher.finalize();
    format!("script:{}", hex::encode_upper(&digest[..8]))
}

pub(super) fn is_content_keyed_unnamed_script(key: &SemanticKey) -> bool {
    matches!(
        key,
        SemanticKey::BuildPhase {
            phase_isa,
            disambiguator,
            ..
        } if phase_isa == "PBXShellScriptBuildPhase" && disambiguator.starts_with("script:")
    )
}

fn compute_doc_keys(
    doc: &PbxDocument,
    side: &'static str,
    base_hints: Option<&BaseKeyHints<'_>>,
) -> Result<RawDocKeys, MergeError> {
    let base_unnamed_phase_ids = base_hints.map(|h| h.unnamed_phase_ids);
    let base_all_phase_ids = base_hints.map(|h| h.all_phase_ids);
    let base_unnamed_scripts = base_hints.map(|h| h.unnamed_scripts_by_target);
    let base_target_names = base_hints.map(|h| h.target_name_by_id);
    let base_effective_paths = base_hints.map(|h| h.effective_path_by_id);
    let base_identity_sigs = base_hints.map(|h| h.id_to_identity_sig);

    let root_id = doc
        .root_object_id()
        .ok_or_else(|| MergeError::InvalidDocument {
            side,
            message: "missing `rootObject`".to_string(),
        })?
        .to_string();

    let raw_objects_slice = doc.objects().ok_or_else(|| MergeError::InvalidDocument {
        side,
        message: "missing `objects` dictionary".to_string(),
    })?;

    let mut raw_objects: HashMap<&str, &PbxValue> = HashMap::with_capacity(raw_objects_slice.len());
    let mut id_to_isa: HashMap<String, String> = HashMap::with_capacity(raw_objects_slice.len());
    let mut id_to_identity_sig: HashMap<String, String> =
        HashMap::with_capacity(raw_objects_slice.len());
    for entry in raw_objects_slice {
        raw_objects.insert(entry.key.as_str(), &entry.value);
        let isa = entry.value.get_str("isa").unwrap_or("Unknown").to_string();
        id_to_identity_sig.insert(
            entry.key.clone(),
            object_identity_signature(&isa, &entry.value),
        );
        id_to_isa.insert(entry.key.clone(), isa);
    }

    let Some(root_val) = raw_objects.get(root_id.as_str()).copied() else {
        return Err(MergeError::InvalidDocument {
            side,
            message: format!("rootObject `{root_id}` missing from `objects`"),
        });
    };

    let mut id_to_key: HashMap<String, SemanticKey> = HashMap::with_capacity(raw_objects.len());
    let mut used_keys: HashSet<SemanticKey> = HashSet::with_capacity(raw_objects.len());
    let mut effective_path_by_id: HashMap<String, String> = HashMap::new();
    let mut pkg_url_by_id: HashMap<String, String> = HashMap::new();
    let mut unnamed_phase_ids: HashSet<String> = HashSet::new();
    let mut all_phase_ids: HashSet<String> = HashSet::new();
    let mut unnamed_scripts_by_target: HashMap<(String, String), Vec<String>> = HashMap::new();

    let mut assign_key = |id: &str, candidate: SemanticKey| {
        if id_to_key.contains_key(id) {
            return;
        }
        let final_key = if used_keys.insert(candidate.clone()) {
            candidate
        } else {
            let isa = raw_objects
                .get(id)
                .and_then(|v| v.get_str("isa"))
                .unwrap_or("Unknown")
                .to_string();
            let fallback = SemanticKey::Raw {
                isa,
                id: id.to_string(),
            };
            used_keys.insert(fallback.clone());
            fallback
        };
        id_to_key.insert(id.to_string(), final_key);
    };

    // 1. Root PBXProject
    assign_key(&root_id, SemanticKey::Project);

    // 2. SwiftPM package references on project (and any global remote package refs)
    for pkg_id in root_val.get_string_list("packageReferences") {
        if let Some(pkg) = raw_objects.get(pkg_id.as_str()) {
            let isa = pkg.get_str("isa").unwrap_or("");
            if isa == "XCRemoteSwiftPackageReference" {
                let norm_url = pkg
                    .get_str("repositoryURL")
                    .map(normalize_repo_url)
                    .unwrap_or_else(|| pkg_id.clone());
                pkg_url_by_id.insert(pkg_id.clone(), norm_url.clone());
                assign_key(
                    &pkg_id,
                    SemanticKey::RemoteSwiftPackageReference {
                        normalized_repo_url: norm_url,
                    },
                );
            } else if isa == "XCLocalSwiftPackageReference" {
                let norm_path = pkg
                    .get_str("relativePath")
                    .or_else(|| pkg.get_str("path"))
                    .map(normalize_path)
                    .unwrap_or_else(|| pkg_id.clone());
                pkg_url_by_id.insert(pkg_id.clone(), norm_path.clone());
                assign_key(
                    &pkg_id,
                    SemanticKey::LocalSwiftPackageReference {
                        normalized_path: norm_path,
                    },
                );
            }
        }
    }
    // Also index any unreferenced XCRemoteSwiftPackageReference by URL
    for (&obj_id, &obj_val) in &raw_objects {
        if obj_val.get_str("isa") == Some("XCRemoteSwiftPackageReference") {
            let norm_url = obj_val
                .get_str("repositoryURL")
                .map(normalize_repo_url)
                .unwrap_or_else(|| obj_id.to_string());
            pkg_url_by_id
                .entry(obj_id.to_string())
                .or_insert_with(|| norm_url.clone());
            assign_key(
                obj_id,
                SemanticKey::RemoteSwiftPackageReference {
                    normalized_repo_url: norm_url,
                },
            );
        }
    }

    // 3. Project configuration list & build configurations
    if let Some(cfg_list_id) = root_val.get_str("buildConfigurationList") {
        index_config_list(
            cfg_list_id,
            ConfigOwner::Project,
            &raw_objects,
            &mut assign_key,
        );
    }

    // 4. Walk PBXGroup / PBXVariantGroup hierarchy starting from mainGroup
    if let Some(main_group_id) = root_val.get_str("mainGroup") {
        assign_key(main_group_id, SemanticKey::MainGroup);
        let main_fs_prefix = raw_objects
            .get(main_group_id)
            .and_then(|g| g.get_str("path"))
            .map(normalize_path)
            .unwrap_or_default();
        let mut visited_groups: HashSet<String> = HashSet::new();
        walk_group_tree(
            main_group_id,
            "",
            &main_fs_prefix,
            &raw_objects,
            &mut visited_groups,
            &mut effective_path_by_id,
            &mut assign_key,
        );
    }

    // 5. Targets, target config lists, product refs, package product deps, target deps, build phases & build files
    let mut target_name_by_id: HashMap<String, String> = HashMap::new();
    let mut target_isa_name_by_id: HashMap<String, (String, String)> = HashMap::new();
    let target_ids = root_val.get_string_list("targets");
    for target_id in &target_ids {
        if let Some(target_val) = raw_objects.get(target_id.as_str()) {
            let isa = target_val
                .get_str("isa")
                .unwrap_or("PBXNativeTarget")
                .to_string();
            let name = base_target_names
                .and_then(|map| map.get(target_id))
                .filter(|(base_isa, _)| base_isa == &isa)
                .map(|(_, base_name)| base_name.clone())
                .unwrap_or_else(|| {
                    target_val
                        .get_str("name")
                        .or_else(|| target_val.get_str("productName"))
                        .unwrap_or(target_id.as_str())
                        .to_string()
                });
            target_name_by_id.insert(target_id.clone(), name.clone());
            target_isa_name_by_id.insert(target_id.clone(), (isa.clone(), name.clone()));
            assign_key(target_id, SemanticKey::Target { isa, name });
        }
    }

    for target_id in &target_ids {
        let Some(target_val) = raw_objects.get(target_id.as_str()) else {
            continue;
        };
        let target_name = target_name_by_id
            .get(target_id)
            .cloned()
            .unwrap_or_else(|| target_id.clone());

        if let Some(cfg_list_id) = target_val.get_str("buildConfigurationList") {
            index_config_list(
                cfg_list_id,
                ConfigOwner::Target(target_name.clone()),
                &raw_objects,
                &mut assign_key,
            );
        }

        if let Some(prod_ref_id) = target_val.get_str("productReference")
            && let Some(prod_val) = raw_objects.get(prod_ref_id)
        {
            let norm_path = prod_val
                .get_str("path")
                .or_else(|| prod_val.get_str("name"))
                .map(normalize_path)
                .unwrap_or_else(|| prod_ref_id.to_string());
            effective_path_by_id
                .entry(prod_ref_id.to_string())
                .or_insert_with(|| format!("$BUILT_PRODUCTS_DIR/{norm_path}"));
            assign_key(
                prod_ref_id,
                SemanticKey::FileReference {
                    group_hierarchy_path: "<products>".to_string(),
                    normalized_path: norm_path,
                },
            );
        }

        // Package product dependencies
        let mut prod_dep_label_by_id: HashMap<String, String> = HashMap::new();
        for dep_id in target_val.get_string_list("packageProductDependencies") {
            if let Some(dep_val) = raw_objects.get(dep_id.as_str()) {
                let product_name = dep_val
                    .get_str("productName")
                    .unwrap_or(dep_id.as_str())
                    .to_string();
                let repo_url = dep_val
                    .get_str("package")
                    .and_then(|pid| pkg_url_by_id.get(pid).cloned())
                    .unwrap_or_default();
                prod_dep_label_by_id
                    .insert(dep_id.clone(), format!("spm:{repo_url}:{product_name}"));
                assign_key(
                    &dep_id,
                    SemanticKey::SwiftPackageProductDependency {
                        target_name: target_name.clone(),
                        normalized_repo_url: repo_url,
                        product_name,
                    },
                );
            }
        }

        // Target dependencies & proxies
        for dep_id in target_val.get_string_list("dependencies") {
            if let Some(dep_val) = raw_objects.get(dep_id.as_str()) {
                let dep_name = dep_val
                    .get_str("target")
                    .and_then(|tid| target_name_by_id.get(tid).cloned())
                    .or_else(|| dep_val.get_str("name").map(ToOwned::to_owned))
                    .or_else(|| {
                        dep_val
                            .get_str("targetProxy")
                            .and_then(|pid| raw_objects.get(pid))
                            .and_then(|p| p.get_str("remoteInfo"))
                            .map(ToOwned::to_owned)
                    })
                    .or_else(|| {
                        dep_val
                            .get_str("productRef")
                            .and_then(|pid| raw_objects.get(pid))
                            .and_then(|p| p.get_str("productName"))
                            .map(|pn| format!("product:{pn}"))
                    })
                    .unwrap_or_else(|| dep_id.clone());
                assign_key(
                    &dep_id,
                    SemanticKey::TargetDependency {
                        owner_target: target_name.clone(),
                        dep_name: dep_name.clone(),
                    },
                );
                if let Some(proxy_id) = dep_val.get_str("targetProxy") {
                    assign_key(
                        proxy_id,
                        SemanticKey::ContainerItemProxy {
                            owner_target: target_name.clone(),
                            dep_name,
                        },
                    );
                }
            }
        }

        // Build phases & their PBXBuildFile entries
        let phase_ids = target_val.get_string_list("buildPhases");
        let present_phase_ids: HashSet<&str> = phase_ids.iter().map(String::as_str).collect();
        let mut claimed_base_scripts: HashSet<String> = HashSet::new();
        let mut isa_counts: HashMap<&str, usize> = HashMap::new();
        for pid in &phase_ids {
            if let Some(isa) = raw_objects.get(pid.as_str()).and_then(|v| v.get_str("isa")) {
                *isa_counts.entry(isa).or_insert(0) += 1;
            }
        }

        for phase_id in &phase_ids {
            all_phase_ids.insert(phase_id.clone());
            let Some(phase_val) = raw_objects.get(phase_id.as_str()) else {
                continue;
            };
            let phase_isa = phase_val
                .get_str("isa")
                .unwrap_or("PBXBuildPhase")
                .to_string();
            let multiple_of_same_isa = isa_counts.get(phase_isa.as_str()).copied().unwrap_or(0) > 1;
            let disambiguator = if multiple_of_same_isa
                || matches!(
                    phase_isa.as_str(),
                    "PBXShellScriptBuildPhase" | "PBXCopyFilesBuildPhase"
                ) {
                if base_unnamed_phase_ids.is_some_and(|set| set.contains(phase_id.as_str())) {
                    format!("id:{phase_id}")
                } else {
                    match phase_val
                        .get_str("name")
                        .filter(|s| !s.is_empty())
                        .or_else(|| phase_val.get_str("dstPath").filter(|s| !s.is_empty()))
                        .map(ToOwned::to_owned)
                    {
                        Some(label) => label,
                        None => {
                            unnamed_phase_ids.insert(phase_id.clone());
                            if phase_isa == "PBXShellScriptBuildPhase" {
                                let fp = unnamed_shell_script_fingerprint(phase_val);
                                if base_unnamed_scripts.is_none() {
                                    unnamed_scripts_by_target
                                        .entry((target_name.clone(), fp))
                                        .or_default()
                                        .push(phase_id.clone());
                                    format!("id:{phase_id}")
                                } else if base_all_phase_ids
                                    .is_some_and(|set| !set.contains(phase_id.as_str()))
                                {
                                    // If a base unnamed script with the exact same content was
                                    // absent on this side (e.g. replaced by an identical phase
                                    // with the other branch's ID in a prior deduplicating merge),
                                    // map back to that base ID so follow-up edits on either branch
                                    // merge cleanly without DeleteVsModify.
                                    let matched_base_id = base_unnamed_scripts
                                        .and_then(|map| map.get(&(target_name.clone(), fp.clone())))
                                        .and_then(|cands| {
                                            cands.iter().find(|cid| {
                                                !present_phase_ids.contains(cid.as_str())
                                                    && !claimed_base_scripts.contains(cid.as_str())
                                            })
                                        })
                                        .cloned();
                                    if let Some(base_pid) = matched_base_id {
                                        claimed_base_scripts.insert(base_pid.clone());
                                        format!("id:{base_pid}")
                                    } else {
                                        fp
                                    }
                                } else {
                                    format!("id:{phase_id}")
                                }
                            } else {
                                format!("id:{phase_id}")
                            }
                        }
                    }
                }
            } else {
                String::new()
            };

            assign_key(
                phase_id,
                SemanticKey::BuildPhase {
                    target_name: target_name.clone(),
                    phase_isa: phase_isa.clone(),
                    disambiguator: disambiguator.clone(),
                },
            );

            let phase_label = if disambiguator.is_empty() {
                phase_isa.clone()
            } else {
                format!("{phase_isa}:{disambiguator}")
            };

            for bf_id in phase_val.get_string_list("files") {
                if let Some(bf_val) = raw_objects.get(bf_id.as_str()) {
                    let norm_path = if let Some(fref_id) = bf_val.get_str("fileRef") {
                        let same_file_identity = base_identity_sigs.is_some_and(|sigs| {
                            sigs.get(fref_id).is_some()
                                && sigs.get(fref_id) == id_to_identity_sig.get(fref_id)
                        });
                        base_effective_paths
                            .filter(|_| same_file_identity)
                            .and_then(|map| map.get(fref_id))
                            .cloned()
                            .or_else(|| effective_path_by_id.get(fref_id).cloned())
                            .or_else(|| {
                                raw_objects.get(fref_id).and_then(|f| {
                                    f.get_str("path")
                                        .or_else(|| f.get_str("name"))
                                        .map(normalize_path)
                                })
                            })
                            .unwrap_or_else(|| fref_id.to_string())
                    } else if let Some(pref_id) = bf_val.get_str("productRef") {
                        prod_dep_label_by_id
                            .get(pref_id)
                            .cloned()
                            .or_else(|| {
                                raw_objects.get(pref_id).map(|dep| {
                                    let pn = dep.get_str("productName").unwrap_or(pref_id);
                                    let ru = dep
                                        .get_str("package")
                                        .and_then(|pid| pkg_url_by_id.get(pid).cloned())
                                        .unwrap_or_default();
                                    format!("spm:{ru}:{pn}")
                                })
                            })
                            .unwrap_or_else(|| format!("spm::{pref_id}"))
                    } else {
                        bf_id.clone()
                    };

                    assign_key(
                        &bf_id,
                        SemanticKey::BuildFile {
                            target_name: target_name.clone(),
                            phase_isa: phase_label.clone(),
                            normalized_path: norm_path,
                        },
                    );
                }
            }
        }
    }

    // 6. Any remaining unvisited objects (orphan files, unattached configs, custom isa)
    let mut remaining_ids: Vec<&str> = raw_objects.keys().copied().collect();
    remaining_ids.sort_unstable();
    for obj_id in remaining_ids {
        let Some(obj_val) = raw_objects.get(obj_id) else {
            continue;
        };
        let isa = obj_val.get_str("isa").unwrap_or("Unknown");
        match isa {
            "PBXFileReference" => {
                let norm_path = obj_val
                    .get_str("path")
                    .or_else(|| obj_val.get_str("name"))
                    .map(normalize_path)
                    .unwrap_or_else(|| obj_id.to_string());
                assign_key(
                    obj_id,
                    SemanticKey::FileReference {
                        group_hierarchy_path: "<orphan>".to_string(),
                        normalized_path: norm_path,
                    },
                );
            }
            "XCSwiftPackageProductDependency" => {
                let product_name = obj_val.get_str("productName").unwrap_or(obj_id).to_string();
                let repo_url = obj_val
                    .get_str("package")
                    .and_then(|pid| pkg_url_by_id.get(pid).cloned())
                    .unwrap_or_default();
                assign_key(
                    obj_id,
                    SemanticKey::SwiftPackageProductDependency {
                        target_name: "<global>".to_string(),
                        normalized_repo_url: repo_url,
                        product_name,
                    },
                );
            }
            "XCConfigurationList" => {
                index_config_list(
                    obj_id,
                    ConfigOwner::Orphan(obj_id.to_string()),
                    &raw_objects,
                    &mut assign_key,
                );
            }
            _ => {
                assign_key(
                    obj_id,
                    SemanticKey::Raw {
                        isa: isa.to_string(),
                        id: obj_id.to_string(),
                    },
                );
            }
        }
    }

    Ok(RawDocKeys {
        id_to_key,
        id_to_isa,
        id_to_identity_sig,
        target_name_by_id: target_isa_name_by_id,
        effective_path_by_id,
        unnamed_phase_ids,
        all_phase_ids,
        unnamed_scripts_by_target,
    })
}

fn lift_indexed_document(
    doc: &PbxDocument,
    side: &'static str,
    keys: &RawDocKeys,
) -> Result<IndexedDoc, MergeError> {
    let raw_objects_slice = doc.objects().ok_or_else(|| MergeError::InvalidDocument {
        side,
        message: "missing `objects` dictionary".to_string(),
    })?;

    // 7. Lift all objects into ID-independent SemanticObject representation
    let mut objects = BTreeMap::new();
    let mut key_to_raw_id = BTreeMap::new();
    for entry in raw_objects_slice {
        let Some(sem_key) = keys.id_to_key.get(&entry.key).cloned() else {
            continue;
        };
        let lifted = lift_object(&entry.value, &keys.id_to_key);
        objects.insert(sem_key.clone(), lifted);
        key_to_raw_id.insert(sem_key, entry.key.clone());
    }

    // 8. Top-level metadata (everything except `objects` and `rootObject`)
    let mut top_level = BTreeMap::new();
    for entry in &doc.root {
        if entry.key != "objects" && entry.key != "rootObject" {
            top_level.insert(entry.key.clone(), entry.value.clone());
        }
    }

    Ok(IndexedDoc {
        header: doc.header.clone(),
        top_level,
        objects,
        key_to_raw_id,
    })
}

fn index_config_list<'a, F>(
    cfg_list_id: &str,
    owner: ConfigOwner,
    raw_objects: &HashMap<&'a str, &'a PbxValue>,
    assign_key: &mut F,
) where
    F: FnMut(&str, SemanticKey),
{
    assign_key(
        cfg_list_id,
        SemanticKey::ConfigurationList {
            owner: owner.clone(),
        },
    );
    if let Some(cfg_list_val) = raw_objects.get(cfg_list_id) {
        for cfg_id in cfg_list_val.get_string_list("buildConfigurations") {
            let config_name = raw_objects
                .get(cfg_id.as_str())
                .and_then(|c| c.get_str("name"))
                .unwrap_or(cfg_id.as_str())
                .to_string();
            assign_key(
                &cfg_id,
                SemanticKey::BuildConfiguration {
                    owner: owner.clone(),
                    config_name,
                },
            );
        }
    }
}

fn walk_group_tree<'a, F>(
    group_id: &str,
    hierarchy_path: &str,
    fs_prefix: &str,
    raw_objects: &HashMap<&'a str, &'a PbxValue>,
    visited_groups: &mut HashSet<String>,
    effective_path_by_id: &mut HashMap<String, String>,
    assign_key: &mut F,
) where
    F: FnMut(&str, SemanticKey),
{
    if !visited_groups.insert(group_id.to_string()) {
        return;
    }
    let Some(group_val) = raw_objects.get(group_id) else {
        return;
    };

    for child_id in group_val.get_string_list("children") {
        let Some(child_val) = raw_objects.get(child_id.as_str()) else {
            continue;
        };
        let isa = child_val.get_str("isa").unwrap_or("");
        match isa {
            "PBXGroup" | "PBXVariantGroup" | "XCVersionGroup" => {
                let label = child_val
                    .get_str("path")
                    .or_else(|| child_val.get_str("name"))
                    .map(normalize_path)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| child_id.clone());
                let next_hierarchy = join_segments(hierarchy_path, &label);
                let next_fs_prefix = match child_val.get_str("sourceTree") {
                    Some("SOURCE_ROOT") => child_val
                        .get_str("path")
                        .map(normalize_path)
                        .unwrap_or_default(),
                    Some("BUILT_PRODUCTS_DIR") => format!(
                        "$BUILT_PRODUCTS_DIR/{}",
                        child_val
                            .get_str("path")
                            .map(normalize_path)
                            .unwrap_or_default()
                    ),
                    _ => match child_val.get_str("path") {
                        Some(p) => join_segments(fs_prefix, &normalize_path(p)),
                        None => fs_prefix.to_string(),
                    },
                };
                effective_path_by_id
                    .entry(child_id.clone())
                    .or_insert_with(|| {
                        if next_fs_prefix.is_empty() {
                            next_hierarchy.clone()
                        } else {
                            next_fs_prefix.clone()
                        }
                    });
                assign_key(
                    &child_id,
                    SemanticKey::Group {
                        isa: isa.to_string(),
                        group_hierarchy_path: hierarchy_path.to_string(),
                        normalized_path: label,
                    },
                );
                walk_group_tree(
                    &child_id,
                    &next_hierarchy,
                    &next_fs_prefix,
                    raw_objects,
                    visited_groups,
                    effective_path_by_id,
                    assign_key,
                );
            }
            "PBXFileSystemSynchronizedRootGroup" | "PBXFileSystemSynchronizedGroup" => {
                let label = child_val
                    .get_str("path")
                    .or_else(|| child_val.get_str("name"))
                    .map(normalize_path)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| child_id.clone());
                assign_key(
                    &child_id,
                    SemanticKey::Group {
                        isa: isa.to_string(),
                        group_hierarchy_path: hierarchy_path.to_string(),
                        normalized_path: label,
                    },
                );
            }
            "PBXFileReference" => {
                let file_label = child_val
                    .get_str("path")
                    .or_else(|| child_val.get_str("name"))
                    .map(normalize_path)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| child_id.clone());
                let eff_path = match child_val.get_str("sourceTree") {
                    Some("SOURCE_ROOT") => file_label.clone(),
                    Some("BUILT_PRODUCTS_DIR") => format!("$BUILT_PRODUCTS_DIR/{file_label}"),
                    Some("SDKROOT") => format!("$SDKROOT/{file_label}"),
                    Some("DEVELOPER_DIR") => format!("$DEVELOPER_DIR/{file_label}"),
                    _ => join_segments(fs_prefix, &file_label),
                };
                effective_path_by_id
                    .entry(child_id.clone())
                    .or_insert(eff_path);
                assign_key(
                    &child_id,
                    SemanticKey::FileReference {
                        group_hierarchy_path: hierarchy_path.to_string(),
                        normalized_path: file_label,
                    },
                );
            }
            _ => {}
        }
    }
}

pub(super) fn is_pbx_24hex_id(s: &str) -> bool {
    s.len() == 24
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'A'..=b'F'))
}

pub(super) fn is_known_isa(isa: &str) -> bool {
    matches!(
        isa,
        "PBXProject"
            | "PBXNativeTarget"
            | "PBXAggregateTarget"
            | "PBXLegacyTarget"
            | "PBXGroup"
            | "PBXVariantGroup"
            | "XCVersionGroup"
            | "PBXFileSystemSynchronizedRootGroup"
            | "PBXFileSystemSynchronizedGroup"
            | "PBXFileSystemSynchronizedBuildFileExceptionSet"
            | "PBXFileSystemSynchronizedProjectBuildPhaseMembershipExceptionSet"
            | "PBXFileReference"
            | "PBXReferenceProxy"
            | "PBXBuildFile"
            | "PBXSourcesBuildPhase"
            | "PBXFrameworksBuildPhase"
            | "PBXResourcesBuildPhase"
            | "PBXShellScriptBuildPhase"
            | "PBXCopyFilesBuildPhase"
            | "PBXHeadersBuildPhase"
            | "PBXRezBuildPhase"
            | "PBXAppleScriptBuildPhase"
            | "PBXBuildRule"
            | "PBXTargetDependency"
            | "PBXContainerItemProxy"
            | "XCConfigurationList"
            | "XCBuildConfiguration"
            | "XCRemoteSwiftPackageReference"
            | "XCLocalSwiftPackageReference"
            | "XCSwiftPackageProductDependency"
    )
}

pub(super) fn is_single_ref_field(isa: &str, key: &str) -> bool {
    match key {
        "mainGroup" | "productRefGroup" if isa == "PBXProject" => true,
        "buildConfigurationList"
            if matches!(
                isa,
                "PBXProject" | "PBXNativeTarget" | "PBXAggregateTarget" | "PBXLegacyTarget"
            ) =>
        {
            true
        }
        "productReference" if isa == "PBXNativeTarget" => true,
        "fileRef" | "productRef" if isa == "PBXBuildFile" => true,
        "baseConfigurationReference" if isa == "XCBuildConfiguration" => true,
        "package" if isa == "XCSwiftPackageProductDependency" => true,
        "target" | "targetProxy" | "productRef" if isa == "PBXTargetDependency" => true,
        "target"
            if matches!(
                isa,
                "PBXFileSystemSynchronizedBuildFileExceptionSet"
                    | "PBXFileSystemSynchronizedProjectBuildPhaseMembershipExceptionSet"
            ) =>
        {
            true
        }
        "containerPortal" | "remoteGlobalIDString" if isa == "PBXContainerItemProxy" => true,
        "remoteRef" if isa == "PBXReferenceProxy" => true,
        "currentVersion" if isa == "XCVersionGroup" => true,
        _ => false,
    }
}

pub(super) fn is_ref_list_field(isa: &str, key: &str) -> bool {
    match key {
        "targets" | "packageReferences" if isa == "PBXProject" => true,
        "buildPhases" | "buildRules" | "dependencies" | "packageProductDependencies"
            if matches!(
                isa,
                "PBXNativeTarget" | "PBXAggregateTarget" | "PBXLegacyTarget"
            ) =>
        {
            true
        }
        "fileSystemSynchronizedGroups"
            if matches!(
                isa,
                "PBXNativeTarget" | "PBXAggregateTarget" | "PBXLegacyTarget" | "PBXGroup"
            ) =>
        {
            true
        }
        "exceptions"
            if matches!(
                isa,
                "PBXFileSystemSynchronizedRootGroup" | "PBXFileSystemSynchronizedGroup"
            ) =>
        {
            true
        }
        "children" if matches!(isa, "PBXGroup" | "PBXVariantGroup" | "XCVersionGroup") => true,
        "files" if isa.ends_with("BuildPhase") => true,
        "buildConfigurations" if isa == "XCConfigurationList" => true,
        _ => false,
    }
}

pub(super) fn is_strict_ordered_ref_list(field_path: &str) -> bool {
    matches!(field_path, "buildPhases" | "buildRules")
}

pub(super) fn is_mandatory_single_ref_field(isa: &str, field: &str) -> bool {
    matches!(
        (isa, field),
        ("PBXReferenceProxy", "remoteRef")
            | ("PBXBuildFile", "fileRef" | "productRef")
            | (
                "PBXContainerItemProxy",
                "containerPortal" | "remoteGlobalIDString"
            )
            | ("PBXFileSystemSynchronizedBuildFileExceptionSet", "target")
            | (
                "PBXFileSystemSynchronizedGroupBuildPhaseMembershipExceptionSet",
                "buildPhase"
            )
            | ("XCSwiftPackageProductDependency", "package")
            | (
                "PBXNativeTarget" | "PBXAggregateTarget" | "PBXLegacyTarget",
                "buildConfigurationList"
            )
            | ("PBXProject", "mainGroup" | "buildConfigurationList")
    )
}

fn lift_object(value: &PbxValue, id_to_key: &HashMap<String, SemanticKey>) -> SemanticObject {
    let isa = value.get_str("isa").unwrap_or("Unknown").to_string();
    let mut fields = BTreeMap::new();
    if let Some(entries) = value.as_dict() {
        for entry in entries {
            let lifted = lift_field(&isa, &entry.key, &entry.value, id_to_key);
            fields.insert(entry.key.clone(), lifted);
        }
    }
    SemanticObject { isa, fields }
}

fn lift_field(
    isa: &str,
    key: &str,
    value: &PbxValue,
    id_to_key: &HashMap<String, SemanticKey>,
) -> SemanticValue {
    if is_single_ref_field(isa, key)
        && let Some(raw_id) = value.as_str()
        && let Some(sem_key) = id_to_key.get(raw_id)
    {
        return SemanticValue::Ref(sem_key.clone());
    }

    if is_ref_list_field(isa, key)
        && let Some(items) = value.as_array()
    {
        let mut refs = Vec::with_capacity(items.len());
        let mut all_strings = true;
        for item in items {
            if let Some(raw_id) = item.value.as_str() {
                let sem_key = id_to_key
                    .get(raw_id)
                    .cloned()
                    .unwrap_or_else(|| SemanticKey::Dangling(raw_id.to_string()));
                refs.push(sem_key);
            } else {
                all_strings = false;
                break;
            }
        }
        if all_strings {
            return SemanticValue::RefList(refs);
        }
    }

    if isa == "PBXProject"
        && key == "projectReferences"
        && let Some(items) = value.as_array()
    {
        let lifted_items = items
            .iter()
            .map(|item| {
                if let Some(entries) = item.value.as_dict() {
                    let mut map = BTreeMap::new();
                    for entry in entries {
                        let val = if matches!(entry.key.as_str(), "ProductGroup" | "ProjectRef") {
                            entry
                                .value
                                .as_str()
                                .and_then(|raw_id| id_to_key.get(raw_id))
                                .map(|k| SemanticValue::Ref(k.clone()))
                                .unwrap_or_else(|| lift_plain_value(&entry.value))
                        } else {
                            lift_plain_value(&entry.value)
                        };
                        map.insert(entry.key.clone(), val);
                    }
                    SemanticValue::Dict(map)
                } else {
                    lift_plain_value(&item.value)
                }
            })
            .collect();
        return SemanticValue::Array(lifted_items);
    }

    if isa == "PBXProject"
        && key == "attributes"
        && let Some(entries) = value.as_dict()
    {
        let mut map = BTreeMap::new();
        for entry in entries {
            if entry.key == "TargetAttributes"
                && let Some(ta_entries) = entry.value.as_dict()
            {
                let mut ta_map = BTreeMap::new();
                for ta in ta_entries {
                    let tkey = id_to_key
                        .get(&ta.key)
                        .cloned()
                        .unwrap_or_else(|| SemanticKey::Dangling(ta.key.clone()));
                    ta_map.insert(tkey, lift_value_with_known_refs(&ta.value, id_to_key));
                }
                map.insert(entry.key.clone(), SemanticValue::TargetAttributes(ta_map));
                continue;
            }
            map.insert(entry.key.clone(), lift_plain_value(&entry.value));
        }
        return SemanticValue::Dict(map);
    }

    if !matches!(key, "isa" | "buildSettings" | "shellScript") {
        return lift_value_with_known_refs(value, id_to_key);
    }

    lift_plain_value(value)
}

fn lift_value_with_known_refs(
    value: &PbxValue,
    id_to_key: &HashMap<String, SemanticKey>,
) -> SemanticValue {
    match value {
        PbxValue::String(s) => {
            if is_pbx_24hex_id(s)
                && let Some(sem_key) = id_to_key.get(s)
            {
                return SemanticValue::Ref(sem_key.clone());
            }
            SemanticValue::Scalar(s.clone())
        }
        PbxValue::Data(d) => SemanticValue::Data(d.clone()),
        PbxValue::Array(items) => SemanticValue::Array(
            items
                .iter()
                .map(|i| lift_value_with_known_refs(&i.value, id_to_key))
                .collect(),
        ),
        PbxValue::Dict(entries) => {
            let mut map = BTreeMap::new();
            for entry in entries {
                map.insert(
                    entry.key.clone(),
                    lift_value_with_known_refs(&entry.value, id_to_key),
                );
            }
            SemanticValue::Dict(map)
        }
    }
}

fn lift_plain_value(value: &PbxValue) -> SemanticValue {
    match value {
        PbxValue::String(s) => SemanticValue::Scalar(s.clone()),
        PbxValue::Data(d) => SemanticValue::Data(d.clone()),
        PbxValue::Array(items) => {
            SemanticValue::Array(items.iter().map(|i| lift_plain_value(&i.value)).collect())
        }
        PbxValue::Dict(entries) => {
            let mut map = BTreeMap::new();
            for entry in entries {
                map.insert(entry.key.clone(), lift_plain_value(&entry.value));
            }
            SemanticValue::Dict(map)
        }
    }
}
