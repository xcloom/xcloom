//! Core 3-way `.pbxproj` reconciliation pipeline: conflict revival, deleted-reference
//! cascade pruning, deterministic object ID assignment, and lowering to commented `PbxDocument`.

use super::index::{
    index_three_way, is_content_keyed_unnamed_script, is_mandatory_single_ref_field,
    is_pbx_24hex_id, is_ref_list_field, is_single_ref_field, SemanticKey, SemanticObject,
    SemanticValue,
};
use super::integrity::{
    collect_dangling_known_input_id_conflicts, verify_pbxproj_integrity_differential,
};
use super::three_way::{
    merge_object_3way, merge_object_added_both, merge_top_level_maps, MergeContext,
};
use super::{
    allocate_deterministic_id, ConflictKind, ConflictPreference, IntegrityViolation, MergeError,
    MergeOutcome, MergeResult, MergeStats, SemanticConflict, SideMergeAnnotations,
};
use crate::pbxproj::{
    parse_pbxproj, serialize_pbxproj, ArrayItem, DictEntry, PbxDocument, PbxGraph, PbxValue,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

fn is_upward_container_edge(
    parent_obj: &SemanticObject,
    child_key: &SemanticKey,
    child_is_direct_delete_vs_modify: bool,
) -> bool {
    let list_has = |field: &str| -> bool {
        matches!(
            parent_obj.fields.get(field),
            Some(SemanticValue::RefList(items)) if items.iter().any(|k| k == child_key)
        )
    };
    let single_is = |field: &str| -> bool {
        matches!(
            parent_obj.fields.get(field),
            Some(SemanticValue::Ref(k)) if k == child_key
        )
    };

    match parent_obj.isa.as_str() {
        // XCBuildConfiguration -> XCConfigurationList
        "XCConfigurationList" => list_has("buildConfigurations"),
        // XCConfigurationList / PBX*BuildPhase -> target / project
        "PBXNativeTarget" | "PBXAggregateTarget" | "PBXLegacyTarget" => {
            single_is("buildConfigurationList") || list_has("buildPhases")
        }
        "PBXProject" => single_is("buildConfigurationList"),
        // PBXFileReference / group / sync-group / ref-proxy -> parent group
        "PBXGroup" | "PBXVariantGroup" | "XCVersionGroup" => list_has("children"),
        // ExceptionSet -> sync group
        "PBXFileSystemSynchronizedRootGroup" | "PBXFileSystemSynchronizedGroup" => {
            list_has("exceptions")
        }
        // Directly modified PBXFileReference (FDEL) -> its PBXBuildFile
        "PBXBuildFile" => child_is_direct_delete_vs_modify && single_is("fileRef"),
        // PBXBuildFile -> PBX*BuildPhase
        other if other.ends_with("BuildPhase") => list_has("files"),
        _ => false,
    }
}

pub(super) fn merge_pbxproj_core(
    base: &str,
    ours: &str,
    theirs: &str,
    pref: ConflictPreference,
) -> Result<(MergeOutcome, SideMergeAnnotations), MergeError> {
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

    let mut conflicts: Vec<SemanticConflict> = Vec::new();
    let warnings: Vec<String>;
    let mut stats = MergeStats::default();

    // 1. Merge top-level metadata keys (`archiveVersion`, `objectVersion`, `classes`, etc.)
    let merged_top_level = merge_top_level_maps(
        &base_idx.top_level,
        &ours_idx.top_level,
        &theirs_idx.top_level,
        pref,
        &mut conflicts,
    );

    // 2. Partition all semantic keys across base / ours / theirs
    let mut all_keys: BTreeSet<SemanticKey> = BTreeSet::new();
    all_keys.extend(base_idx.objects.keys().cloned());
    all_keys.extend(ours_idx.objects.keys().cloned());
    all_keys.extend(theirs_idx.objects.keys().cloned());

    let mut deleted_keys: HashSet<SemanticKey> = HashSet::new();
    let mut resurrected_keys: HashSet<SemanticKey> = HashSet::new();
    let mut direct_resurrected: HashSet<SemanticKey> = HashSet::new();

    #[derive(Clone, Copy)]
    enum KeyPlan<'a> {
        ThreeWay(&'a SemanticObject, &'a SemanticObject, &'a SemanticObject),
        AddedOurs(&'a SemanticObject),
        AddedTheirs(&'a SemanticObject),
        AddedBoth(&'a SemanticObject, &'a SemanticObject),
    }

    let mut plans: BTreeMap<SemanticKey, KeyPlan<'_>> = BTreeMap::new();

    for key in &all_keys {
        let b = base_idx.objects.get(key);
        let o = ours_idx.objects.get(key);
        let t = theirs_idx.objects.get(key);

        match (b, o, t) {
            (Some(bo), Some(oo), Some(to)) => {
                plans.insert(key.clone(), KeyPlan::ThreeWay(bo, oo, to));
            }
            (None, Some(oo), None) => {
                stats.objects_added += 1;
                plans.insert(key.clone(), KeyPlan::AddedOurs(oo));
            }
            (None, None, Some(to)) => {
                stats.objects_added += 1;
                plans.insert(key.clone(), KeyPlan::AddedTheirs(to));
            }
            (None, Some(oo), Some(to)) => {
                stats.objects_deduplicated += 1;
                plans.insert(key.clone(), KeyPlan::AddedBoth(oo, to));
            }
            (Some(_), None, None) => {
                stats.objects_deleted += 1;
                deleted_keys.insert(key.clone());
            }
            (Some(bo), None, Some(to)) => {
                if bo == to {
                    stats.objects_deleted += 1;
                    deleted_keys.insert(key.clone());
                } else {
                    match pref {
                        ConflictPreference::Report => {
                            conflicts.push(SemanticConflict {
                                kind: ConflictKind::DeleteVsModify,
                                subject: key.canonical(),
                                field: None,
                                base_value: Some(bo.display_summary()),
                                ours_value: None,
                                theirs_value: Some(to.display_summary()),
                                description: format!(
                                    "object `{}` was deleted on ours but modified on theirs",
                                    key.canonical()
                                ),
                                ours_object_id: None,
                                theirs_object_id: None,
                            });
                        }
                        ConflictPreference::PreferOurs => {
                            stats.objects_deleted += 1;
                            deleted_keys.insert(key.clone());
                        }
                        ConflictPreference::PreferTheirs => {
                            resurrected_keys.insert(key.clone());
                            direct_resurrected.insert(key.clone());
                            plans.insert(key.clone(), KeyPlan::AddedTheirs(to));
                        }
                    }
                }
            }
            (Some(bo), Some(oo), None) => {
                if bo == oo {
                    stats.objects_deleted += 1;
                    deleted_keys.insert(key.clone());
                } else {
                    match pref {
                        ConflictPreference::Report => {
                            conflicts.push(SemanticConflict {
                                kind: ConflictKind::DeleteVsModify,
                                subject: key.canonical(),
                                field: None,
                                base_value: Some(bo.display_summary()),
                                ours_value: Some(oo.display_summary()),
                                theirs_value: None,
                                description: format!(
                                    "object `{}` was modified on ours but deleted on theirs",
                                    key.canonical()
                                ),
                                ours_object_id: None,
                                theirs_object_id: None,
                            });
                        }
                        ConflictPreference::PreferOurs => {
                            resurrected_keys.insert(key.clone());
                            direct_resurrected.insert(key.clone());
                            plans.insert(key.clone(), KeyPlan::AddedOurs(oo));
                        }
                        ConflictPreference::PreferTheirs => {
                            stats.objects_deleted += 1;
                            deleted_keys.insert(key.clone());
                        }
                    }
                }
            }
            (None, None, None) => {}
        }
    }

    // 3. Merge fields for every surviving object (looping if conflict resolution resurrects
    // any DeleteVsReference target kept by the preferred side so ref lists stay consistent).
    let mut merged_objects: BTreeMap<SemanticKey, SemanticObject>;
    loop {
        let mut iter_warnings = Vec::new();
        merged_objects = BTreeMap::new();
        {
            let mut ctx = MergeContext {
                deleted_keys: &deleted_keys,
                resurrected_keys: &resurrected_keys,
                pref,
                conflicts: &mut conflicts,
                warnings: &mut iter_warnings,
            };
            for (key, plan) in &plans {
                let merged = match *plan {
                    KeyPlan::ThreeWay(bo, oo, to) => merge_object_3way(key, bo, oo, to, &mut ctx),
                    KeyPlan::AddedOurs(oo) => oo.clone(),
                    KeyPlan::AddedTheirs(to) => to.clone(),
                    KeyPlan::AddedBoth(oo, to) => merge_object_added_both(key, oo, to, &mut ctx),
                };
                merged_objects.insert(key.clone(), merged);
            }
        }

        if pref == ConflictPreference::Report {
            warnings = iter_warnings;
            break;
        }

        // Restrict revival strictly (Rule 4 / Item c):
        // (1) Direct DeleteVsReference ONLY when an object newly added on the preferred side, OR a
        //     reference newly added on the preferred side compared to `base`, points to a deleted
        //     key in `pref_idx`. NEVER revive pre-existing `base` children of a revived container
        //     (so clean deletions like `GDEL/theirs` DemoApp.swift stay deleted!).
        // (2) Strictly UPWARD along container chains only (`is_upward_container_edge`):
        //     XCBuildConfiguration -> XCConfigurationList -> target,
        //     PBXBuildFile -> BuildPhase -> target,
        //     file/group/syncGroup -> parent group,
        //     directly modified PBXFileReference -> its PBXBuildFile (FDEL).
        //     NEVER revive downward into deleted children or unrelated dependents (X5 GRDB.framework).
        let pref_idx = match pref {
            ConflictPreference::PreferOurs => &ours_idx,
            ConflictPreference::PreferTheirs => &theirs_idx,
            ConflictPreference::Report => unreachable!(),
        };
        let mut newly_resurrected_keys: BTreeSet<SemanticKey> = BTreeSet::new();

        // (1) Direct DeleteVsReference from references newly added by the preferred side
        for (owner_key, plan) in &plans {
            let pref_obj = match (*plan, pref) {
                (KeyPlan::AddedOurs(oo), ConflictPreference::PreferOurs) => Some(oo),
                (KeyPlan::AddedTheirs(to), ConflictPreference::PreferTheirs) => Some(to),
                (KeyPlan::AddedBoth(oo, _), ConflictPreference::PreferOurs) => Some(oo),
                (KeyPlan::AddedBoth(_, to), ConflictPreference::PreferTheirs) => Some(to),
                (KeyPlan::ThreeWay(_, oo, _), ConflictPreference::PreferOurs) => Some(oo),
                (KeyPlan::ThreeWay(_, _, to), ConflictPreference::PreferTheirs) => Some(to),
                _ => None,
            };
            let Some(pref_obj) = pref_obj else {
                continue;
            };
            let mut pref_refs = BTreeSet::new();
            pref_obj.collect_refs(&mut pref_refs);
            if let Some(base_obj) = base_idx.objects.get(owner_key) {
                // Only references newly added on `pref` relative to `base` (skip pre-existing base children!)
                if matches!(plan, KeyPlan::ThreeWay(_, _, _))
                    || direct_resurrected.contains(owner_key)
                {
                    let mut base_refs = BTreeSet::new();
                    base_obj.collect_refs(&mut base_refs);
                    for target_ref in pref_refs.difference(&base_refs) {
                        if deleted_keys.contains(target_ref)
                            && pref_idx.objects.contains_key(target_ref)
                        {
                            newly_resurrected_keys.insert(target_ref.clone());
                        }
                    }
                }
            } else {
                // Brand-new object added by `pref`
                for target_ref in pref_refs {
                    if deleted_keys.contains(&target_ref)
                        && pref_idx.objects.contains_key(&target_ref)
                    {
                        newly_resurrected_keys.insert(target_ref);
                    }
                }
            }
        }

        // (2) Strictly upward along container chains (and mandatory single-ref dependencies like
        // PBXReferenceProxy.remoteRef -> PBXContainerItemProxy.containerPortal) for already-
        // resurrected keys, plus target-owned components (buildConfigurationList + all its
        // buildConfigurations, productReference, buildPhases + live-fileRef PBXBuildFiles,
        // dependencies, packageProductDependencies, buildRules) strictly for resurrected targets.
        // Never revives RefList children of revived groups (e.g. GDEL DemoApp.swift stays deleted).
        if !resurrected_keys.is_empty() {
            let revive_if_deleted = |dep_key: &SemanticKey, out: &mut BTreeSet<SemanticKey>| {
                if deleted_keys.contains(dep_key) && pref_idx.objects.contains_key(dep_key) {
                    out.insert(dep_key.clone());
                }
            };
            for res_key in &resurrected_keys {
                if let Some(res_obj) = pref_idx.objects.get(res_key) {
                    for (field, val) in &res_obj.fields {
                        if is_mandatory_single_ref_field(&res_obj.isa, field)
                            && let SemanticValue::Ref(dep_key) = val
                        {
                            revive_if_deleted(dep_key, &mut newly_resurrected_keys);
                        }
                    }
                    // Target-owned revival: when a target is revived, restore its own
                    // productReference, buildConfigurationList + ALL its buildConfigurations,
                    // buildPhases (and PBXBuildFiles whose fileRef/productRef is not deleted),
                    // dependencies, packageProductDependencies, and buildRules so the revived
                    // target builds a real product rather than an empty shell.
                    if matches!(
                        res_obj.isa.as_str(),
                        "PBXNativeTarget" | "PBXAggregateTarget" | "PBXLegacyTarget"
                    ) {
                        if let Some(SemanticValue::Ref(prod)) =
                            res_obj.fields.get("productReference")
                        {
                            revive_if_deleted(prod, &mut newly_resurrected_keys);
                        }
                        if let Some(SemanticValue::Ref(cfg_list_key)) =
                            res_obj.fields.get("buildConfigurationList")
                        {
                            revive_if_deleted(cfg_list_key, &mut newly_resurrected_keys);
                            if let Some(cfg_list_obj) = pref_idx.objects.get(cfg_list_key)
                                && let Some(SemanticValue::RefList(cfgs)) =
                                    cfg_list_obj.fields.get("buildConfigurations")
                            {
                                for cfg_key in cfgs {
                                    revive_if_deleted(cfg_key, &mut newly_resurrected_keys);
                                }
                            }
                        }
                        for list_field in [
                            "buildPhases",
                            "dependencies",
                            "packageProductDependencies",
                            "buildRules",
                        ] {
                            if let Some(SemanticValue::RefList(items)) =
                                res_obj.fields.get(list_field)
                            {
                                for item_key in items {
                                    revive_if_deleted(item_key, &mut newly_resurrected_keys);
                                    if list_field == "buildPhases"
                                        && let Some(phase_obj) = pref_idx.objects.get(item_key)
                                        && let Some(SemanticValue::RefList(files)) =
                                            phase_obj.fields.get("files")
                                    {
                                        for bf_key in files {
                                            if !deleted_keys.contains(bf_key) {
                                                continue;
                                            }
                                            let Some(bf_obj) = pref_idx.objects.get(bf_key) else {
                                                continue;
                                            };
                                            let ref_alive = match (
                                                bf_obj.fields.get("fileRef"),
                                                bf_obj.fields.get("productRef"),
                                            ) {
                                                (Some(SemanticValue::Ref(fr)), _) => {
                                                    !deleted_keys.contains(fr)
                                                }
                                                (_, Some(SemanticValue::Ref(pr))) => {
                                                    !deleted_keys.contains(pr)
                                                }
                                                _ => true,
                                            };
                                            if ref_alive {
                                                newly_resurrected_keys.insert(bf_key.clone());
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            for (parent_key, parent_obj) in &pref_idx.objects {
                if !deleted_keys.contains(parent_key) {
                    continue;
                }
                if resurrected_keys.iter().any(|child_key| {
                    is_upward_container_edge(
                        parent_obj,
                        child_key,
                        direct_resurrected.contains(child_key),
                    )
                }) {
                    newly_resurrected_keys.insert(parent_key.clone());
                }
            }
        }

        if newly_resurrected_keys.is_empty() {
            warnings = iter_warnings;
            break;
        }
        for k in newly_resurrected_keys {
            if let Some(obj) = pref_idx.objects.get(&k) {
                let plan = match pref {
                    ConflictPreference::PreferOurs => KeyPlan::AddedOurs(obj),
                    ConflictPreference::PreferTheirs => KeyPlan::AddedTheirs(obj),
                    ConflictPreference::Report => unreachable!(),
                };
                deleted_keys.remove(&k);
                resurrected_keys.insert(k.clone());
                plans.insert(k, plan);
            }
        }
    }

    // 4. Delete-vs-reference guard & empty XCConfigurationList conflict guard: in Report mode,
    // emit explicit conflicts; in conflict-resolution mode, cascade-delete ONLY objects not
    // present in BOTH branches and verify revived targets remain complete.
    let mut annotations = SideMergeAnnotations::default();
    if pref == ConflictPreference::Report {
        for (owner_key, obj) in &merged_objects {
            let mut refs = BTreeSet::new();
            obj.collect_refs(&mut refs);
            for target_ref in refs {
                if deleted_keys.contains(&target_ref) {
                    conflicts.push(SemanticConflict {
                        kind: ConflictKind::DeleteVsReference,
                        subject: target_ref.canonical(),
                        field: Some(owner_key.canonical()),
                        base_value: base_idx
                            .objects
                            .get(&target_ref)
                            .map(SemanticObject::display_summary),
                        ours_value: ours_idx
                            .objects
                            .get(&target_ref)
                            .map(SemanticObject::display_summary),
                        theirs_value: theirs_idx
                            .objects
                            .get(&target_ref)
                            .map(SemanticObject::display_summary),
                        description: format!(
                            "surviving object `{}` references deleted object `{}`",
                            owner_key.canonical(),
                            target_ref.canonical()
                        ),
                        ours_object_id: None,
                        theirs_object_id: None,
                    });
                }
            }
            // Empty XCConfigurationList caused by disjoint config deletions across both branches
            // MUST report a conflict rather than cascading upward or emitting an empty config list.
            if obj.isa == "XCConfigurationList" {
                let merged_empty = match obj.fields.get("buildConfigurations") {
                    Some(SemanticValue::RefList(l)) => l.is_empty(),
                    _ => true,
                };
                let any_input_non_empty = [
                    base_idx.objects.get(owner_key),
                    ours_idx.objects.get(owner_key),
                    theirs_idx.objects.get(owner_key),
                ]
                .into_iter()
                .flatten()
                .any(|inp| {
                    matches!(
                        inp.fields.get("buildConfigurations"),
                        Some(SemanticValue::RefList(l)) if !l.is_empty()
                    )
                });
                if merged_empty && any_input_non_empty {
                    conflicts.push(SemanticConflict {
                        kind: ConflictKind::DeleteVsModify,
                        subject: owner_key.canonical(),
                        field: Some("buildConfigurations".to_string()),
                        base_value: base_idx
                            .objects
                            .get(owner_key)
                            .map(SemanticObject::display_summary),
                        ours_value: ours_idx
                            .objects
                            .get(owner_key)
                            .map(SemanticObject::display_summary),
                        theirs_value: theirs_idx
                            .objects
                            .get(owner_key)
                            .map(SemanticObject::display_summary),
                        description: format!(
                            "merging disjoint configuration deletions would leave `{}` with no buildConfigurations",
                            owner_key.canonical()
                        ),
                        ours_object_id: None,
                        theirs_object_id: None,
                    });
                }
            }
        }
    } else {
        let both_present_keys: HashSet<SemanticKey> = ours_idx
            .objects
            .keys()
            .filter(|k| theirs_idx.objects.contains_key(*k))
            .cloned()
            .collect();
        let initial_deleted = deleted_keys.clone();
        prune_deleted_references(&mut merged_objects, &mut deleted_keys, &both_present_keys);
        let mut newly_pruned: Vec<SemanticKey> =
            deleted_keys.difference(&initial_deleted).cloned().collect();
        newly_pruned.sort();
        for key in newly_pruned {
            let id_hint = ours_idx
                .key_to_raw_id
                .get(&key)
                .or_else(|| theirs_idx.key_to_raw_id.get(&key))
                .or_else(|| base_idx.key_to_raw_id.get(&key))
                .map(|id| format!(" [id={id}]"))
                .unwrap_or_default();
            annotations
                .pruned
                .push(format!("{}{}", key.canonical(), id_hint));
        }

        let mut revived_list: Vec<SemanticKey> = resurrected_keys
            .iter()
            .filter(|k| merged_objects.contains_key(*k))
            .cloned()
            .collect();
        revived_list.sort();
        for key in revived_list {
            let id_hint = match pref {
                ConflictPreference::PreferOurs => ours_idx
                    .key_to_raw_id
                    .get(&key)
                    .or_else(|| base_idx.key_to_raw_id.get(&key)),
                ConflictPreference::PreferTheirs => theirs_idx
                    .key_to_raw_id
                    .get(&key)
                    .or_else(|| base_idx.key_to_raw_id.get(&key)),
                ConflictPreference::Report => None,
            }
            .map(|id| format!(" [id={id}]"))
            .unwrap_or_default();
            annotations
                .revived
                .push(format!("{}{}", key.canonical(), id_hint));
        }

        // Verify every revived target kept its own productReference and buildPhases/sources
        // (never emit an empty-shell revived target; trigger clean per-side fallback instead).
        let pref_idx = match pref {
            ConflictPreference::PreferOurs => &ours_idx,
            ConflictPreference::PreferTheirs => &theirs_idx,
            ConflictPreference::Report => unreachable!(),
        };
        for key in &resurrected_keys {
            let (Some(pref_obj), Some(merged_obj)) =
                (pref_idx.objects.get(key), merged_objects.get(key))
            else {
                continue;
            };
            if !matches!(
                pref_obj.isa.as_str(),
                "PBXNativeTarget" | "PBXAggregateTarget" | "PBXLegacyTarget"
            ) {
                continue;
            }
            let target_id = pref_idx
                .key_to_raw_id
                .get(key)
                .cloned()
                .unwrap_or_else(|| key.canonical());
            if pref_obj.fields.contains_key("productReference")
                && !merged_obj.fields.contains_key("productReference")
            {
                return Err(MergeError::Integrity(vec![
                    IntegrityViolation::MissingRequiredReference {
                        id: target_id,
                        isa: pref_obj.isa.clone(),
                        requirement: "revived target lost its productReference".to_string(),
                    },
                ]));
            }
            let pref_had_phases = matches!(
                pref_obj.fields.get("buildPhases"),
                Some(SemanticValue::RefList(l)) if !l.is_empty()
            );
            let merged_phases = match merged_obj.fields.get("buildPhases") {
                Some(SemanticValue::RefList(l)) => l.as_slice(),
                _ => &[],
            };
            if pref_had_phases && merged_phases.is_empty() {
                return Err(MergeError::Integrity(vec![
                    IntegrityViolation::MissingRequiredReference {
                        id: target_id,
                        isa: pref_obj.isa.clone(),
                        requirement: "revived target lost all buildPhases".to_string(),
                    },
                ]));
            }
            if let Some(SemanticValue::RefList(pref_phase_keys)) =
                pref_obj.fields.get("buildPhases")
            {
                for phase_key in pref_phase_keys {
                    let Some(pref_phase) = pref_idx.objects.get(phase_key) else {
                        continue;
                    };
                    if pref_phase.isa != "PBXSourcesBuildPhase" {
                        continue;
                    }
                    let pref_had_files = matches!(
                        pref_phase.fields.get("files"),
                        Some(SemanticValue::RefList(l)) if !l.is_empty()
                    );
                    let merged_has_files = merged_objects.get(phase_key).is_some_and(|mp| {
                        matches!(
                            mp.fields.get("files"),
                            Some(SemanticValue::RefList(l)) if !l.is_empty()
                        )
                    });
                    if pref_had_files && !merged_has_files {
                        return Err(MergeError::Integrity(vec![
                            IntegrityViolation::MissingRequiredReference {
                                id: target_id,
                                isa: pref_obj.isa.clone(),
                                requirement:
                                    "revived target lost all source files in PBXSourcesBuildPhase"
                                        .to_string(),
                            },
                        ]));
                    }
                }
            }
        }
    }

    if !conflicts.is_empty() {
        attach_conflict_object_ids(
            &mut conflicts,
            &ours_idx.key_to_raw_id,
            &theirs_idx.key_to_raw_id,
        );
        conflicts.sort();
        conflicts.dedup();
        return Ok((MergeOutcome::Conflict(conflicts), annotations));
    }

    // 5. Assign final object IDs deterministically (preserving original branch IDs on conflict sides)
    let key_to_final_id = assign_final_ids(
        &merged_objects,
        &base_idx.key_to_raw_id,
        &ours_idx.key_to_raw_id,
        &theirs_idx.key_to_raw_id,
        pref,
    );

    // 6. Lower merged semantic objects back into a PbxDocument
    let header = if ours_idx.header == theirs_idx.header {
        ours_idx.header
    } else if ours_idx.header == base_idx.header {
        theirs_idx.header
    } else if theirs_idx.header == base_idx.header {
        ours_idx.header
    } else {
        match pref {
            ConflictPreference::PreferOurs => ours_idx.header,
            ConflictPreference::PreferTheirs => theirs_idx.header,
            ConflictPreference::Report => base_idx.header,
        }
    }
    .or_else(|| Some(crate::pbxproj::DEFAULT_UTF8_HEADER.to_string()));

    let root_object_id = key_to_final_id
        .get(&SemanticKey::Project)
        .cloned()
        .ok_or_else(|| MergeError::Integrity(vec![IntegrityViolation::MissingRootObject]))?;

    let mut lowered_objects = Vec::with_capacity(merged_objects.len());
    for (key, sem_obj) in &merged_objects {
        let final_id = key_to_final_id
            .get(key)
            .expect("every surviving semantic key has an assigned final ID")
            .clone();
        let value = lower_object(sem_obj, &key_to_final_id);
        lowered_objects.push(DictEntry::new(final_id, value));
    }

    let mut root_entries = Vec::new();
    for (k, v) in merged_top_level {
        root_entries.push(DictEntry::new(k, v));
    }
    root_entries.push(DictEntry::new("objects", PbxValue::Dict(lowered_objects)));
    root_entries.push(DictEntry::with_comments(
        "rootObject",
        None,
        PbxValue::String(root_object_id),
        Some("Project object".to_string()),
    ));

    let mut document = PbxDocument {
        header,
        root: root_entries,
    };

    // 7. Regenerate accurate Xcode inline comments for all object IDs and references
    populate_xcode_comments(&mut document);

    // 7b. Defense-in-depth dangling-ref guard for unknown/future objects or raw 24-hex IDs:
    // if any surviving object still contains a 24-hex ID that existed in base/ours/theirs
    // objects maps but was removed from the merged document, report DeleteVsReference.
    if pref == ConflictPreference::Report {
        let mut known_input_ids: HashSet<&str> = HashSet::new();
        for input_doc in [&base_doc, &ours_doc, &theirs_doc] {
            if let Some(objs) = input_doc.objects() {
                for e in objs {
                    known_input_ids.insert(e.key.as_str());
                }
            }
        }
        let mut raw_dangling_conflicts = Vec::new();
        collect_dangling_known_input_id_conflicts(
            &document,
            &known_input_ids,
            &mut raw_dangling_conflicts,
        );
        if !raw_dangling_conflicts.is_empty() {
            attach_conflict_object_ids(
                &mut raw_dangling_conflicts,
                &ours_idx.key_to_raw_id,
                &theirs_idx.key_to_raw_id,
            );
            raw_dangling_conflicts.sort();
            raw_dangling_conflicts.dedup();
            return Ok((MergeOutcome::Conflict(raw_dangling_conflicts), annotations));
        }
    }

    // 8. Run differential post-merge graph integrity check (flag only violations not already
    // present in base, ours, or theirs so pre-existing quirks never fail a clean merge).
    verify_pbxproj_integrity_differential(&document, &[&base_doc, &ours_doc, &theirs_doc])
        .map_err(MergeError::Integrity)?;

    stats.objects_total = merged_objects.len();
    let content = serialize_pbxproj(&document);

    Ok((
        MergeOutcome::Clean(MergeResult {
            content,
            document,
            stats,
            warnings,
        }),
        annotations,
    ))
}

fn semantic_value_has_dangling_ref(
    val: &SemanticValue,
    live_keys: &HashSet<SemanticKey>,
    deleted_keys: &HashSet<SemanticKey>,
) -> bool {
    match val {
        SemanticValue::Ref(k) => deleted_keys.contains(k) || !live_keys.contains(k),
        _ => false,
    }
}

fn object_violates_mandatory_refs(
    obj: &SemanticObject,
    live_keys: &HashSet<SemanticKey>,
    deleted_keys: &HashSet<SemanticKey>,
) -> bool {
    // Any mandatory single-ref field pointing to a deleted object (includes PBXBuildFile.fileRef /
    // productRef when present and deleted, while preserving pre-existing empty `{isa = PBXBuildFile; }`).
    if obj.fields.iter().any(|(field, val)| {
        is_mandatory_single_ref_field(&obj.isa, field)
            && semantic_value_has_dangling_ref(val, live_keys, deleted_keys)
    }) {
        return true;
    }

    let field_alive = |name: &str| -> bool {
        match obj.fields.get(name) {
            Some(SemanticValue::Ref(k)) => !deleted_keys.contains(k) && live_keys.contains(k),
            Some(SemanticValue::Scalar(s)) => !s.trim().is_empty(),
            _ => false,
        }
    };

    match obj.isa.as_str() {
        "PBXReferenceProxy" => !field_alive("remoteRef"),
        "PBXTargetDependency" => {
            !field_alive("target") && !field_alive("targetProxy") && !field_alive("productRef")
        }
        // Never cascade-delete an empty XCConfigurationList upward to delete its owning target or
        // project; let differential integrity fail so Rule 2 falls back that side cleanly to the
        // branch's verbatim file with dropped changes listed.
        _ => false,
    }
}

fn prune_semantic_value(
    val: &mut SemanticValue,
    live_keys: &HashSet<SemanticKey>,
    deleted_keys: &HashSet<SemanticKey>,
) -> bool {
    match val {
        SemanticValue::Ref(k) => {
            matches!(k, SemanticKey::Dangling(_))
                || !(deleted_keys.contains(k) || !live_keys.contains(k))
        }
        SemanticValue::RefList(list) => {
            list.retain(|k| {
                matches!(k, SemanticKey::Dangling(_))
                    || (!deleted_keys.contains(k) && live_keys.contains(k))
            });
            true
        }
        SemanticValue::TargetAttributes(map) => {
            map.retain(|k, v| {
                if !matches!(k, SemanticKey::Dangling(_))
                    && (deleted_keys.contains(k) || !live_keys.contains(k))
                {
                    return false;
                }
                prune_semantic_value(v, live_keys, deleted_keys);
                true
            });
            true
        }
        SemanticValue::Dict(map) => {
            let mut to_remove = Vec::new();
            for (k, v) in map.iter_mut() {
                if !prune_semantic_value(v, live_keys, deleted_keys) {
                    to_remove.push(k.clone());
                }
            }
            for k in to_remove {
                map.remove(&k);
            }
            true
        }
        SemanticValue::Array(items) => {
            items.retain_mut(|item| {
                if let SemanticValue::Dict(map) = item {
                    let has_dead_proj_ref = map.iter().any(|(k, v)| {
                        matches!(k.as_str(), "ProductGroup" | "ProjectRef")
                            && semantic_value_has_dangling_ref(v, live_keys, deleted_keys)
                    });
                    if has_dead_proj_ref {
                        return false;
                    }
                }
                prune_semantic_value(item, live_keys, deleted_keys)
            });
            true
        }
        SemanticValue::Scalar(_) | SemanticValue::Data(_) => true,
    }
}

fn prune_deleted_references(
    merged_objects: &mut BTreeMap<SemanticKey, SemanticObject>,
    deleted_keys: &mut HashSet<SemanticKey>,
    both_present_keys: &HashSet<SemanticKey>,
) {
    loop {
        merged_objects.retain(|k, _| !deleted_keys.contains(k));
        let live_keys: HashSet<SemanticKey> = merged_objects.keys().cloned().collect();
        let mut cascade_delete: BTreeSet<SemanticKey> = BTreeSet::new();

        // 1. Cascade-delete objects whose mandatory reference invariants are broken, NEVER pruning
        // an object present in BOTH `ours` and `theirs`.
        for (owner_key, obj) in merged_objects.iter() {
            if !both_present_keys.contains(owner_key)
                && object_violates_mandatory_refs(obj, &live_keys, deleted_keys)
            {
                cascade_delete.insert(owner_key.clone());
            }
        }

        if !cascade_delete.is_empty() {
            for k in cascade_delete {
                deleted_keys.insert(k.clone());
                merged_objects.remove(&k);
            }
            continue;
        }

        // 2. Strip remaining dead refs from lists, dicts, optional single refs, etc.
        for obj in merged_objects.values_mut() {
            let mut drop_fields = Vec::new();
            for (field, val) in obj.fields.iter_mut() {
                let was_non_empty_sync_groups = field == "fileSystemSynchronizedGroups"
                    && matches!(val, SemanticValue::RefList(l) if !l.is_empty());
                if !prune_semantic_value(val, &live_keys, deleted_keys)
                    || (was_non_empty_sync_groups
                        && matches!(val, SemanticValue::RefList(l) if l.is_empty()))
                {
                    drop_fields.push(field.clone());
                }
            }
            for f in drop_fields {
                obj.fields.remove(&f);
            }
        }

        // 3. Cascade-delete PBXBuildFile (and its orphaned fileRef) when the fileRef has no
        // surviving parent group or synchronized folder (e.g. GDEL deleted parent PBXGroup),
        // NEVER pruning an object present in BOTH `ours` and `theirs`.
        let mut parented_keys: HashSet<SemanticKey> = HashSet::new();
        for (k, obj) in merged_objects.iter() {
            if matches!(
                obj.isa.as_str(),
                "PBXGroup" | "PBXVariantGroup" | "XCVersionGroup"
            ) {
                if let Some(SemanticValue::RefList(children)) = obj.fields.get("children") {
                    for c in children {
                        parented_keys.insert(c.clone());
                    }
                }
            } else if matches!(
                obj.isa.as_str(),
                "PBXFileSystemSynchronizedRootGroup" | "PBXFileSystemSynchronizedGroup"
            ) {
                parented_keys.insert(k.clone());
            }
        }
        let mut unparented_cascade: BTreeSet<SemanticKey> = BTreeSet::new();
        for (bf_key, obj) in merged_objects.iter() {
            if obj.isa == "PBXBuildFile"
                && let Some(SemanticValue::Ref(fref_key)) = obj.fields.get("fileRef")
                && !parented_keys.contains(fref_key)
            {
                if !both_present_keys.contains(bf_key) {
                    unparented_cascade.insert(bf_key.clone());
                }
                if !both_present_keys.contains(fref_key) {
                    unparented_cascade.insert(fref_key.clone());
                }
            }
        }
        if !unparented_cascade.is_empty() {
            for k in unparented_cascade {
                deleted_keys.insert(k.clone());
                merged_objects.remove(&k);
            }
            continue;
        }

        // 4. Cascade-delete objects unreachable from PBXProject (`rootObject`), e.g. orphaned
        // XCConfigurationList/XCBuildConfiguration/ExceptionSet after target/group deletion,
        // NEVER pruning an object present in BOTH `ours` and `theirs`.
        if merged_objects.contains_key(&SemanticKey::Project) {
            let mut reachable: HashSet<SemanticKey> = HashSet::with_capacity(merged_objects.len());
            let mut queue: std::collections::VecDeque<SemanticKey> =
                std::collections::VecDeque::new();
            reachable.insert(SemanticKey::Project);
            queue.push_back(SemanticKey::Project);
            while let Some(curr) = queue.pop_front() {
                if let Some(obj) = merged_objects.get(&curr) {
                    let mut refs = BTreeSet::new();
                    obj.collect_refs(&mut refs);
                    for r in refs {
                        if merged_objects.contains_key(&r) && reachable.insert(r.clone()) {
                            queue.push_back(r);
                        }
                    }
                }
            }
            let unreachable: Vec<SemanticKey> = merged_objects
                .keys()
                .filter(|k| !reachable.contains(*k) && !both_present_keys.contains(*k))
                .cloned()
                .collect();
            if !unreachable.is_empty() {
                for k in unreachable {
                    deleted_keys.insert(k.clone());
                    merged_objects.remove(&k);
                }
                continue;
            }
        }

        break;
    }
}

fn attach_conflict_object_ids(
    conflicts: &mut [SemanticConflict],
    ours_ids: &BTreeMap<SemanticKey, String>,
    theirs_ids: &BTreeMap<SemanticKey, String>,
) {
    let ours_by_canon: HashMap<String, String> = ours_ids
        .iter()
        .map(|(k, id)| (k.canonical(), id.clone()))
        .collect();
    let theirs_by_canon: HashMap<String, String> = theirs_ids
        .iter()
        .map(|(k, id)| (k.canonical(), id.clone()))
        .collect();
    let ours_raw_set: HashSet<&str> = ours_ids.values().map(String::as_str).collect();
    let theirs_raw_set: HashSet<&str> = theirs_ids.values().map(String::as_str).collect();

    for c in conflicts.iter_mut() {
        if c.ours_object_id.is_none() {
            c.ours_object_id = ours_by_canon.get(&c.subject).cloned().or_else(|| {
                if is_pbx_24hex_id(&c.subject) && ours_raw_set.contains(c.subject.as_str()) {
                    Some(c.subject.clone())
                } else {
                    None
                }
            });
        }
        if c.theirs_object_id.is_none() {
            c.theirs_object_id = theirs_by_canon.get(&c.subject).cloned().or_else(|| {
                if is_pbx_24hex_id(&c.subject) && theirs_raw_set.contains(c.subject.as_str()) {
                    Some(c.subject.clone())
                } else {
                    None
                }
            });
        }
    }
}

/// Assigns final 24-hex object IDs deterministically and commutatively.
///
/// - Objects present in `base` retain their `base` ID.
/// - Newly added identical unnamed `PBXShellScriptBuildPhase` objects deduplicated across both
///   branches retain `ours`'s original 24-hex ID (unless it collides with another object's ID),
///   because once committed into `base` unnamed phases are keyed by `id:<24hex>` on later merges.
/// - Other objects independently added on both branches with different IDs receive a deterministic
///   SHA-256-derived 24-hex uppercase ID computed solely from their `SemanticKey`.
/// - Objects added on a single side keep that side's ID unless it collides with another object's ID,
///   in which case colliding newly-added objects deterministically receive SHA-256 IDs.
fn assign_final_ids(
    merged_objects: &BTreeMap<SemanticKey, SemanticObject>,
    base_ids: &BTreeMap<SemanticKey, String>,
    ours_ids: &BTreeMap<SemanticKey, String>,
    theirs_ids: &BTreeMap<SemanticKey, String>,
    pref: ConflictPreference,
) -> BTreeMap<SemanticKey, String> {
    let mut assigned: BTreeMap<SemanticKey, String> = BTreeMap::new();
    let mut used: HashSet<String> = HashSet::new();

    // Pass 1: preserve base IDs
    for key in merged_objects.keys() {
        if let Some(bid) = base_ids.get(key)
            && used.insert(bid.clone())
        {
            assigned.insert(key.clone(), bid.clone());
        }
    }

    // Pass 2: gather preferred raw IDs for newly added objects to detect cross-object collisions symmetrically
    let mut preferred: BTreeMap<SemanticKey, Option<String>> = BTreeMap::new();
    let mut id_claim_count: HashMap<String, usize> = HashMap::new();

    for key in merged_objects.keys() {
        if assigned.contains_key(key) {
            continue;
        }
        let pref_id = match (ours_ids.get(key), theirs_ids.get(key)) {
            (Some(oid), Some(tid)) => match pref {
                ConflictPreference::PreferOurs => {
                    // Rule 3: On the ours conflict side, keep ours's original 24-hex ID so
                    // stderr-reported IDs and scheme BlueprintIdentifiers match verbatim.
                    Some(oid.clone())
                }
                ConflictPreference::PreferTheirs => {
                    // Rule 3: On the theirs conflict side, keep theirs's original 24-hex ID.
                    Some(tid.clone())
                }
                ConflictPreference::Report => {
                    if oid == tid || is_content_keyed_unnamed_script(key) {
                        // For deduplicated unnamed PBXShellScriptBuildPhase additions, preserve
                        // `ours`'s original 24-hex ID so subsequent edits merge cleanly.
                        Some(oid.clone())
                    } else {
                        // Concurrent independent addition with different IDs -> deterministic SHA-256 ID
                        None
                    }
                }
            },
            (Some(oid), None) => Some(oid.clone()),
            (None, Some(tid)) => Some(tid.clone()),
            (None, None) => None,
        };
        if let Some(ref pid) = pref_id {
            *id_claim_count.entry(pid.clone()).or_insert(0) += 1;
        }
        preferred.insert(key.clone(), pref_id);
    }

    // Pass 3: finalize IDs for newly added objects (iterating BTreeMap in canonical SemanticKey order)
    for (key, pref) in preferred {
        let kept = pref.filter(|pid| {
            !used.contains(pid) && id_claim_count.get(pid).copied().unwrap_or(0) == 1
        });
        let final_id = match kept {
            Some(pid) => {
                used.insert(pid.clone());
                pid
            }
            None => allocate_deterministic_id(&key.canonical(), &mut used),
        };
        assigned.insert(key, final_id);
    }

    assigned
}

fn lower_object(obj: &SemanticObject, key_to_id: &BTreeMap<SemanticKey, String>) -> PbxValue {
    let mut entries = Vec::with_capacity(obj.fields.len());
    for (k, v) in &obj.fields {
        entries.push(DictEntry::new(k.clone(), lower_value(v, key_to_id)));
    }
    PbxValue::Dict(entries)
}

fn lower_key(k: &SemanticKey, key_to_id: &BTreeMap<SemanticKey, String>) -> String {
    if let SemanticKey::Dangling(raw_id) = k {
        return raw_id.clone();
    }
    key_to_id.get(k).cloned().unwrap_or_else(|| k.canonical())
}

fn lower_value(value: &SemanticValue, key_to_id: &BTreeMap<SemanticKey, String>) -> PbxValue {
    match value {
        SemanticValue::Scalar(s) => PbxValue::String(s.clone()),
        SemanticValue::Data(d) => PbxValue::Data(d.clone()),
        SemanticValue::Ref(k) => PbxValue::String(lower_key(k, key_to_id)),
        SemanticValue::RefList(list) => PbxValue::Array(
            list.iter()
                .map(|k| ArrayItem::string(lower_key(k, key_to_id), None))
                .collect(),
        ),
        SemanticValue::Array(items) => PbxValue::Array(
            items
                .iter()
                .map(|item| ArrayItem::new(lower_value(item, key_to_id), None))
                .collect(),
        ),
        SemanticValue::Dict(map) => PbxValue::Dict(
            map.iter()
                .map(|(k, v)| DictEntry::new(k.clone(), lower_value(v, key_to_id)))
                .collect(),
        ),
        SemanticValue::TargetAttributes(map) => PbxValue::Dict(
            map.iter()
                .map(|(k, v)| DictEntry::new(lower_key(k, key_to_id), lower_value(v, key_to_id)))
                .collect(),
        ),
    }
}

fn populate_xcode_comments(doc: &mut PbxDocument) {
    let Ok(graph) = PbxGraph::from_document(doc) else {
        return;
    };
    let comments: HashMap<String, String> = graph
        .objects
        .keys()
        .filter_map(|id| graph.display_comment(id).map(|c| (id.clone(), c)))
        .collect();

    if let Some(objects) = doc.objects_mut() {
        for obj_entry in objects.iter_mut() {
            obj_entry.key_comment = comments.get(&obj_entry.key).cloned();
            let isa = obj_entry.value.get_str("isa").unwrap_or("").to_string();
            if let Some(fields) = obj_entry.value.as_dict_mut() {
                for field in fields.iter_mut() {
                    if is_single_ref_field(&isa, &field.key) {
                        if let Some(target_id) = field.value.as_str() {
                            field.value_comment = comments.get(target_id).cloned();
                        }
                    } else if is_ref_list_field(&isa, &field.key) {
                        if let Some(items) = field.value.as_array_mut() {
                            for item in items.iter_mut() {
                                if let Some(target_id) = item.value.as_str() {
                                    item.comment = comments.get(target_id).cloned();
                                }
                            }
                        }
                    } else if isa == "PBXProject"
                        && field.key == "projectReferences"
                        && let Some(items) = field.value.as_array_mut()
                    {
                        for item in items.iter_mut() {
                            if let Some(entries) = item.value.as_dict_mut() {
                                for entry in entries.iter_mut() {
                                    if matches!(entry.key.as_str(), "ProductGroup" | "ProjectRef")
                                        && let Some(target_id) = entry.value.as_str()
                                    {
                                        entry.value_comment = comments.get(target_id).cloned();
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
