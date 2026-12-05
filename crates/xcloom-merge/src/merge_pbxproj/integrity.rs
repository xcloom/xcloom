//! Structural, referential, reachability, parenting, and cycle integrity verifier for `.pbxproj` graphs.

use super::index::{is_known_isa, is_pbx_24hex_id, is_ref_list_field, is_single_ref_field};
use super::{ConflictKind, IntegrityViolation, SemanticConflict};
use crate::pbxproj::{PbxDocument, PbxValue};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

fn is_internal_container_proxy(val: &PbxValue, objects_map: &HashMap<&str, &PbxValue>) -> bool {
    val.get_str("containerPortal")
        .and_then(|portal_id| objects_map.get(portal_id))
        .and_then(|portal_val| portal_val.get_str("isa"))
        == Some("PBXProject")
}

fn scan_generic_24hex_refs<'a, F>(field_path: &str, value: &'a PbxValue, on_id: &mut F)
where
    F: FnMut(&str, &'a str),
{
    match value {
        PbxValue::String(s) => {
            if is_pbx_24hex_id(s) {
                on_id(field_path, s.as_str());
            }
        }
        PbxValue::Array(items) => {
            for item in items {
                scan_generic_24hex_refs(field_path, &item.value, on_id);
            }
        }
        PbxValue::Dict(entries) => {
            for entry in entries {
                if is_pbx_24hex_id(&entry.key) {
                    on_id(field_path, entry.key.as_str());
                }
                let child_path = format!("{field_path}.{}", entry.key);
                scan_generic_24hex_refs(&child_path, &entry.value, on_id);
            }
        }
        PbxValue::Data(_) => {}
    }
}

pub(super) fn collect_dangling_known_input_id_conflicts(
    doc: &PbxDocument,
    known_input_ids: &HashSet<&str>,
    conflicts: &mut Vec<SemanticConflict>,
) {
    let Some(objects_slice) = doc.objects() else {
        return;
    };
    let mut objects_map: HashMap<&str, &PbxValue> = HashMap::with_capacity(objects_slice.len());
    for entry in objects_slice {
        objects_map.insert(entry.key.as_str(), &entry.value);
    }

    for entry in objects_slice {
        let from_id = entry.key.as_str();
        let val = &entry.value;
        let isa = val.get_str("isa").unwrap_or("Unknown");
        let internal_proxy =
            isa == "PBXContainerItemProxy" && is_internal_container_proxy(val, &objects_map);
        if let Some(fields) = val.as_dict() {
            for field in fields {
                if matches!(field.key.as_str(), "isa" | "buildSettings" | "shellScript") {
                    continue;
                }
                if isa == "PBXContainerItemProxy"
                    && field.key == "remoteGlobalIDString"
                    && !internal_proxy
                {
                    continue;
                }
                scan_generic_24hex_refs(&field.key, &field.value, &mut |fpath, candidate_id| {
                    if known_input_ids.contains(candidate_id)
                        && !objects_map.contains_key(candidate_id)
                    {
                        conflicts.push(SemanticConflict {
                            kind: ConflictKind::DeleteVsReference,
                            subject: candidate_id.to_string(),
                            field: Some(format!("{isa}::{from_id}.{fpath}")),
                            base_value: Some(candidate_id.to_string()),
                            ours_value: None,
                            theirs_value: None,
                            description: format!(
                                "surviving object `{isa}` (`{from_id}`).{fpath} references removed object ID `{candidate_id}`"
                            ),
                            ours_object_id: None,
                            theirs_object_id: None,
                        });
                    }
                });
            }
        }
    }
}

/// Detailed output of `verify_pbxproj_integrity_detailed`: hard `violations` fail verification,
/// while non-fatal Xcode quirks (such as empty `{isa = PBXBuildFile; }` entries) surface as
/// `warnings`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegrityCheckResult {
    pub violations: Vec<IntegrityViolation>,
    pub warnings: Vec<String>,
}

/// Verifies structural and referential integrity of a `.pbxproj` document:
/// - `rootObject` exists in `objects` and has `isa == "PBXProject"`
/// - No duplicate object IDs or objects missing `isa`
/// - Every referenced child, `fileRef`, `productRef`, `buildPhase`, `buildConfigurationList`,
///   `productReference`, `buildConfiguration`, `target`, `packageReference`, `package`,
///   `baseConfigurationReference`, `fileSystemSynchronizedGroups`, `exceptions`, `remoteRef`,
///   internal `remoteGlobalIDString`, `projectReferences`, `TargetAttributes` key, and 24-hex ID
///   fields on unknown/future `isa` objects exists in `objects`
/// - All objects are reachable from `rootObject`, every reachable build-phase `PBXBuildFile.fileRef`
///   has a parent group or synchronized folder, and mandatory references hold
/// - `PBXGroup` / `PBXVariantGroup` / `XCVersionGroup` hierarchy is acyclic.
pub fn verify_pbxproj_integrity(doc: &PbxDocument) -> Result<(), Vec<IntegrityViolation>> {
    let report = verify_pbxproj_integrity_detailed(doc);
    if report.violations.is_empty() {
        Ok(())
    } else {
        Err(report.violations)
    }
}

/// Differential integrity check for 3-way merges: returns `Err` ONLY for violations in `doc`
/// that were NOT already present in any of `inputs` (`base`, `ours`, `theirs`), so pre-existing
/// quirks in real-world projects never break a clean merge. Returns non-fatal warnings on `Ok`.
pub fn verify_pbxproj_integrity_differential(
    doc: &PbxDocument,
    inputs: &[&PbxDocument],
) -> Result<Vec<String>, Vec<IntegrityViolation>> {
    let detailed = verify_pbxproj_integrity_detailed(doc);
    if detailed.violations.is_empty() {
        return Ok(detailed.warnings);
    }
    let baseline: HashSet<IntegrityViolation> = inputs
        .iter()
        .flat_map(|input| verify_pbxproj_integrity_detailed(input).violations)
        .collect();
    let new_violations: Vec<IntegrityViolation> = detailed
        .violations
        .into_iter()
        .filter(|v| !baseline.contains(v))
        .collect();
    if new_violations.is_empty() {
        Ok(detailed.warnings)
    } else {
        Err(new_violations)
    }
}

/// Verifies structural and referential integrity of a `.pbxproj` document, returning both hard
/// `violations` and non-fatal `warnings` (such as empty `{isa = PBXBuildFile; }` entries).
pub fn verify_pbxproj_integrity_detailed(doc: &PbxDocument) -> IntegrityCheckResult {
    let mut violations = Vec::new();
    let mut warnings = Vec::new();

    let Some(objects_slice) = doc.objects() else {
        violations.push(IntegrityViolation::MissingObjectsDict);
        return IntegrityCheckResult {
            violations,
            warnings,
        };
    };

    let mut objects_map: HashMap<&str, &PbxValue> = HashMap::with_capacity(objects_slice.len());
    for entry in objects_slice {
        if objects_map
            .insert(entry.key.as_str(), &entry.value)
            .is_some()
        {
            violations.push(IntegrityViolation::DuplicateObjectId {
                id: entry.key.clone(),
            });
        }
    }

    match doc.root_object_id() {
        None => violations.push(IntegrityViolation::MissingRootObject),
        Some(root_id) => match objects_map.get(root_id) {
            None => violations.push(IntegrityViolation::RootObjectNotFound {
                root_id: root_id.to_string(),
            }),
            Some(root_val) => {
                let isa = root_val.get_str("isa").unwrap_or("");
                if isa != "PBXProject" {
                    violations.push(IntegrityViolation::RootObjectWrongIsa {
                        root_id: root_id.to_string(),
                        found_isa: isa.to_string(),
                    });
                }
            }
        },
    }

    let check_ref = |from_id: &str,
                     from_isa: &str,
                     field: &str,
                     target_id: &str,
                     violations: &mut Vec<IntegrityViolation>| {
        if !objects_map.contains_key(target_id) {
            violations.push(IntegrityViolation::DanglingReference {
                from_id: from_id.to_string(),
                from_isa: from_isa.to_string(),
                field: field.to_string(),
                target_id: target_id.to_string(),
            });
        }
    };

    let mut group_edges: BTreeMap<&str, Vec<&str>> = BTreeMap::new();

    for entry in objects_slice {
        let id = entry.key.as_str();
        let val = &entry.value;
        let Some(isa) = val.get_str("isa") else {
            violations.push(IntegrityViolation::MissingIsa { id: id.to_string() });
            continue;
        };

        // Single reference fields (excluding conditional remoteGlobalIDString handled below)
        for field in [
            "mainGroup",
            "productRefGroup",
            "buildConfigurationList",
            "productReference",
            "fileRef",
            "productRef",
            "baseConfigurationReference",
            "package",
            "target",
            "targetProxy",
            "containerPortal",
            "remoteRef",
            "currentVersion",
        ] {
            if is_single_ref_field(isa, field)
                && let Some(target_id) = val.get_str(field)
            {
                check_ref(id, isa, field, target_id, &mut violations);
            }
        }

        // PBXContainerItemProxy.remoteGlobalIDString: check only when containerPortal is the
        // internal PBXProject object (external cross-project .xcodeproj proxies reference IDs
        // living in the subproject, not this objects map).
        if isa == "PBXContainerItemProxy"
            && is_internal_container_proxy(val, &objects_map)
            && let Some(target_id) = val.get_str("remoteGlobalIDString")
        {
            check_ref(id, isa, "remoteGlobalIDString", target_id, &mut violations);
        }

        // Reference list fields
        for field in [
            "children",
            "files",
            "targets",
            "buildPhases",
            "buildRules",
            "dependencies",
            "packageReferences",
            "packageProductDependencies",
            "buildConfigurations",
            "fileSystemSynchronizedGroups",
            "exceptions",
        ] {
            if is_ref_list_field(isa, field)
                && let Some(items) = val.get(field).and_then(PbxValue::as_array)
            {
                for item in items {
                    if let Some(target_id) = item.value.as_str() {
                        check_ref(id, isa, field, target_id, &mut violations);
                    }
                }
            }
        }

        // PBXProject.projectReferences: list of { ProductGroup = <id>; ProjectRef = <id>; }
        if isa == "PBXProject" {
            if let Some(proj_refs) = val.get("projectReferences").and_then(PbxValue::as_array) {
                for item in proj_refs {
                    if let Some(dict) = item.value.as_dict() {
                        for kv in dict {
                            if matches!(kv.key.as_str(), "ProductGroup" | "ProjectRef")
                                && let Some(target_id) = kv.value.as_str()
                            {
                                let field_label = format!("projectReferences.{}", kv.key);
                                check_ref(id, isa, &field_label, target_id, &mut violations);
                            }
                        }
                    }
                }
            }

            // PBXProject.attributes.TargetAttributes target keys
            if let Some(ta) = val
                .get("attributes")
                .and_then(|a| a.get("TargetAttributes"))
                .and_then(PbxValue::as_dict)
            {
                for ta_entry in ta {
                    check_ref(
                        id,
                        isa,
                        "attributes.TargetAttributes",
                        &ta_entry.key,
                        &mut violations,
                    );
                    if let Some(test_target_id) = ta_entry.value.get_str("TestTargetID")
                        && is_pbx_24hex_id(test_target_id)
                    {
                        check_ref(
                            id,
                            isa,
                            "attributes.TargetAttributes.TestTargetID",
                            test_target_id,
                            &mut violations,
                        );
                    }
                }
            }
        }

        // Mandatory reference invariants (Rule 1):
        match isa {
            "PBXReferenceProxy" => {
                if val.get_str("remoteRef").is_none_or(|s| s.trim().is_empty()) {
                    violations.push(IntegrityViolation::MissingRequiredReference {
                        id: id.to_string(),
                        isa: isa.to_string(),
                        requirement: "remoteRef must be present and non-empty".to_string(),
                    });
                }
            }
            "PBXTargetDependency" => {
                let has_target = val.get_str("target").is_some_and(|s| !s.trim().is_empty());
                let has_proxy = val
                    .get_str("targetProxy")
                    .is_some_and(|s| !s.trim().is_empty());
                let has_prod = val
                    .get_str("productRef")
                    .is_some_and(|s| !s.trim().is_empty());
                if !has_target && !has_proxy && !has_prod {
                    violations.push(IntegrityViolation::MissingRequiredReference {
                        id: id.to_string(),
                        isa: isa.to_string(),
                        requirement:
                            "at least one of target, targetProxy, or productRef must be present"
                                .to_string(),
                    });
                }
            }
            "PBXBuildFile" => {
                let has_file = val.get_str("fileRef").is_some_and(|s| !s.trim().is_empty());
                let has_prod = val
                    .get_str("productRef")
                    .is_some_and(|s| !s.trim().is_empty());
                if !has_file && !has_prod {
                    warnings.push(format!(
                        "PBXBuildFile `{id}` has neither fileRef nor productRef (empty Xcode build file entry)"
                    ));
                }
            }
            "XCConfigurationList" => {
                let count = val
                    .get("buildConfigurations")
                    .and_then(PbxValue::as_array)
                    .map_or(0, |a| a.len());
                if count == 0 {
                    violations.push(IntegrityViolation::MissingRequiredReference {
                        id: id.to_string(),
                        isa: isa.to_string(),
                        requirement: "buildConfigurations must be non-empty".to_string(),
                    });
                }
            }
            _ => {}
        }

        // Generic dangling-ref check for unknown/future isa objects: inspect any 24-hex ID
        // inside string/array/dict fields (excluding buildSettings / shellScript / isa).
        if !is_known_isa(isa)
            && let Some(fields) = val.as_dict()
        {
            for field in fields {
                if matches!(field.key.as_str(), "isa" | "buildSettings" | "shellScript") {
                    continue;
                }
                scan_generic_24hex_refs(&field.key, &field.value, &mut |fpath, target_id| {
                    check_ref(id, isa, fpath, target_id, &mut violations);
                });
            }
        }

        // Record group edges for cycle detection
        if matches!(isa, "PBXGroup" | "PBXVariantGroup" | "XCVersionGroup") {
            let children: Vec<&str> = val
                .get("children")
                .and_then(PbxValue::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|i| i.value.as_str())
                        .filter(|cid| {
                            objects_map
                                .get(cid)
                                .and_then(|v| v.get_str("isa"))
                                .is_some_and(|cisa| {
                                    matches!(
                                        cisa,
                                        "PBXGroup" | "PBXVariantGroup" | "XCVersionGroup"
                                    )
                                })
                        })
                        .collect()
                })
                .unwrap_or_default();
            group_edges.insert(id, children);
        }
    }

    // Reachability check from `rootObject` and parent-group check for `PBXBuildFile.fileRef`
    if let Some(root_id) = doc.root_object_id()
        && objects_map.contains_key(root_id)
    {
        let mut reachable: HashSet<&str> = HashSet::with_capacity(objects_map.len());
        let mut queue: std::collections::VecDeque<&str> = std::collections::VecDeque::new();
        reachable.insert(root_id);
        queue.push_back(root_id);

        while let Some(curr_id) = queue.pop_front() {
            let Some(val) = objects_map.get(curr_id).copied() else {
                continue;
            };
            if let Some(fields) = val.as_dict() {
                for field in fields {
                    if matches!(field.key.as_str(), "isa" | "buildSettings" | "shellScript") {
                        continue;
                    }
                    scan_generic_24hex_refs(&field.key, &field.value, &mut |_fpath, target_id| {
                        if objects_map.contains_key(target_id) && reachable.insert(target_id) {
                            queue.push_back(target_id);
                        }
                    });
                    // Also handle non-24hex custom object keys (e.g. short test IDs) on
                    // known single/list reference fields.
                    match &field.value {
                        PbxValue::String(s) => {
                            if objects_map.contains_key(s.as_str()) && reachable.insert(s.as_str())
                            {
                                queue.push_back(s.as_str());
                            }
                        }
                        PbxValue::Array(items) => {
                            for item in items {
                                if let Some(s) = item.value.as_str() {
                                    if objects_map.contains_key(s) && reachable.insert(s) {
                                        queue.push_back(s);
                                    }
                                } else if let Some(entries) = item.value.as_dict() {
                                    for kv in entries {
                                        if let Some(s) = kv.value.as_str()
                                            && objects_map.contains_key(s)
                                            && reachable.insert(s)
                                        {
                                            queue.push_back(s);
                                        }
                                    }
                                }
                            }
                        }
                        PbxValue::Dict(entries) => {
                            for kv in entries {
                                if objects_map.contains_key(kv.key.as_str())
                                    && reachable.insert(kv.key.as_str())
                                {
                                    queue.push_back(kv.key.as_str());
                                }
                            }
                        }
                        PbxValue::Data(_) => {}
                    }
                }
            }
        }

        for entry in objects_slice {
            let id = entry.key.as_str();
            if !reachable.contains(id) {
                let isa = entry.value.get_str("isa").unwrap_or("Unknown");
                violations.push(IntegrityViolation::UnreachableObject {
                    id: id.to_string(),
                    isa: isa.to_string(),
                });
            }
        }

        // Collect every file/reference ID parented by a reachable PBXGroup / PBXVariantGroup /
        // XCVersionGroup or synchronized folder.
        let mut parented_file_ids: HashSet<&str> = HashSet::new();
        for &id in &reachable {
            let Some(val) = objects_map.get(id).copied() else {
                continue;
            };
            let isa = val.get_str("isa").unwrap_or("");
            if matches!(isa, "PBXGroup" | "PBXVariantGroup" | "XCVersionGroup") {
                if let Some(items) = val.get("children").and_then(PbxValue::as_array) {
                    for item in items {
                        if let Some(cid) = item.value.as_str() {
                            parented_file_ids.insert(cid);
                        }
                    }
                }
            } else if matches!(
                isa,
                "PBXFileSystemSynchronizedRootGroup" | "PBXFileSystemSynchronizedGroup"
            ) {
                parented_file_ids.insert(id);
            }
        }

        // Every PBXBuildFile inside any reachable build phase whose `fileRef` exists must have
        // a parent group or synchronized folder (note: files in groups without a PBXBuildFile
        // are valid — READMEs, headers, Info.plist — and are never flagged).
        for &phase_id in &reachable {
            let Some(phase_val) = objects_map.get(phase_id).copied() else {
                continue;
            };
            let phase_isa = phase_val.get_str("isa").unwrap_or("");
            if !phase_isa.ends_with("BuildPhase") {
                continue;
            }
            if let Some(files) = phase_val.get("files").and_then(PbxValue::as_array) {
                for item in files {
                    let Some(bf_id) = item.value.as_str() else {
                        continue;
                    };
                    let Some(bf_val) = objects_map.get(bf_id).copied() else {
                        continue;
                    };
                    let Some(file_ref_id) = bf_val.get_str("fileRef") else {
                        continue;
                    };
                    if !objects_map.contains_key(file_ref_id) {
                        continue; // already reported as DanglingReference
                    }
                    if !parented_file_ids.contains(file_ref_id) {
                        violations.push(IntegrityViolation::UnparentedBuildFileRef {
                            build_phase_id: phase_id.to_string(),
                            build_file_id: bf_id.to_string(),
                            file_ref_id: file_ref_id.to_string(),
                        });
                    }
                }
            }
        }
    }

    // 3-color DFS cycle detection over group graph
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Color {
        White,
        Gray,
        Black,
    }
    let mut color: HashMap<&str, Color> = group_edges.keys().map(|&k| (k, Color::White)).collect();
    let mut stack: Vec<&str> = Vec::new();

    fn dfs<'a>(
        node: &'a str,
        edges: &BTreeMap<&'a str, Vec<&'a str>>,
        color: &mut HashMap<&'a str, Color>,
        stack: &mut Vec<&'a str>,
        violations: &mut Vec<IntegrityViolation>,
    ) {
        color.insert(node, Color::Gray);
        stack.push(node);
        if let Some(children) = edges.get(node) {
            for &child in children {
                match color.get(child).copied().unwrap_or(Color::White) {
                    Color::Gray => {
                        if let Some(idx) = stack.iter().position(|&n| n == child) {
                            let mut cycle: Vec<String> =
                                stack[idx..].iter().map(|s| (*s).to_string()).collect();
                            cycle.push(child.to_string());
                            violations.push(IntegrityViolation::GroupCycle { cycle });
                        }
                    }
                    Color::White => {
                        dfs(child, edges, color, stack, violations);
                    }
                    Color::Black => {}
                }
            }
        }
        stack.pop();
        color.insert(node, Color::Black);
    }

    for &group_id in group_edges.keys() {
        if color.get(group_id).copied() == Some(Color::White) {
            dfs(
                group_id,
                &group_edges,
                &mut color,
                &mut stack,
                &mut violations,
            );
        }
    }

    violations.sort();
    violations.dedup();
    warnings.sort();
    warnings.dedup();
    IntegrityCheckResult {
        violations,
        warnings,
    }
}
