//! Pure 3-way semantic merging of objects, dictionaries, `TargetAttributes`, scalar arrays,
//! and anchor-partitioned `RefList` sequences.

use super::index::{
    is_content_keyed_unnamed_script, is_strict_ordered_ref_list, SemanticKey, SemanticObject,
    SemanticValue,
};
use super::{ConflictKind, ConflictPreference, SemanticConflict};
use crate::pbxproj::PbxValue;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

pub(super) struct MergeContext<'a> {
    pub(super) deleted_keys: &'a HashSet<SemanticKey>,
    pub(super) resurrected_keys: &'a HashSet<SemanticKey>,
    pub(super) pref: ConflictPreference,
    pub(super) conflicts: &'a mut Vec<SemanticConflict>,
    pub(super) warnings: &'a mut Vec<String>,
}

pub(super) fn merge_top_level_maps(
    base: &BTreeMap<String, PbxValue>,
    ours: &BTreeMap<String, PbxValue>,
    theirs: &BTreeMap<String, PbxValue>,
    pref: ConflictPreference,
    conflicts: &mut Vec<SemanticConflict>,
) -> BTreeMap<String, PbxValue> {
    let mut keys = BTreeSet::new();
    keys.extend(base.keys().cloned());
    keys.extend(ours.keys().cloned());
    keys.extend(theirs.keys().cloned());

    let mut out = BTreeMap::new();
    for k in keys {
        let b = base.get(&k);
        let o = ours.get(&k);
        let t = theirs.get(&k);
        let eq = |a: Option<&PbxValue>, c: Option<&PbxValue>| match (a, c) {
            (None, None) => true,
            (Some(x), Some(y)) => x.structurally_eq(y),
            _ => false,
        };

        if eq(o, t) {
            if let Some(v) = o {
                out.insert(k, v.clone());
            }
        } else if eq(o, b) {
            if let Some(v) = t {
                out.insert(k, v.clone());
            }
        } else if eq(t, b) {
            if let Some(v) = o {
                out.insert(k, v.clone());
            }
        } else {
            match pref {
                ConflictPreference::Report => {
                    conflicts.push(SemanticConflict {
                        kind: ConflictKind::TopLevelDivergence,
                        subject: "pbxproj::root".to_string(),
                        field: Some(k.clone()),
                        base_value: b.map(|v| format!("{v:?}")),
                        ours_value: o.map(|v| format!("{v:?}")),
                        theirs_value: t.map(|v| format!("{v:?}")),
                        description: format!("divergent edits to top-level key `{k}`"),
                        ours_object_id: None,
                        theirs_object_id: None,
                    });
                }
                ConflictPreference::PreferOurs => {
                    if let Some(v) = o {
                        out.insert(k, v.clone());
                    }
                }
                ConflictPreference::PreferTheirs => {
                    if let Some(v) = t {
                        out.insert(k, v.clone());
                    }
                }
            }
        }
    }
    out
}

pub(super) fn merge_object_3way(
    key: &SemanticKey,
    base: &SemanticObject,
    ours: &SemanticObject,
    theirs: &SemanticObject,
    ctx: &mut MergeContext<'_>,
) -> SemanticObject {
    let mut field_keys = BTreeSet::new();
    field_keys.extend(base.fields.keys().cloned());
    field_keys.extend(ours.fields.keys().cloned());
    field_keys.extend(theirs.fields.keys().cloned());

    let mut merged = BTreeMap::new();
    for fk in field_keys {
        let bv = base.fields.get(&fk);
        let ov = ours.fields.get(&fk);
        let tv = theirs.fields.get(&fk);

        if let Some(val) = merge_value_3way(
            &key.canonical(),
            &fk,
            bv,
            ov,
            tv,
            fk == "buildSettings",
            ctx,
        ) {
            merged.insert(fk, val);
        }
    }

    SemanticObject {
        isa: base.isa.clone(),
        fields: merged,
    }
}

pub(super) fn merge_object_added_both(
    key: &SemanticKey,
    ours: &SemanticObject,
    theirs: &SemanticObject,
    ctx: &mut MergeContext<'_>,
) -> SemanticObject {
    let mut field_keys = BTreeSet::new();
    field_keys.extend(ours.fields.keys().cloned());
    field_keys.extend(theirs.fields.keys().cloned());

    let mut merged = BTreeMap::new();
    for fk in field_keys {
        let ov = ours.fields.get(&fk);
        let tv = theirs.fields.get(&fk);
        match (ov, tv) {
            (Some(o), Some(t)) if o == t => {
                merged.insert(fk, o.clone());
            }
            (Some(o), None) => {
                merged.insert(fk, o.clone());
            }
            (None, Some(t)) => {
                merged.insert(fk, t.clone());
            }
            (Some(SemanticValue::RefList(ol)), Some(SemanticValue::RefList(tl))) => {
                let list = merge_ref_list(&key.canonical(), &fk, &[], ol, tl, ctx);
                merged.insert(fk, SemanticValue::RefList(list));
            }
            (Some(SemanticValue::Dict(od)), Some(SemanticValue::Dict(td))) => {
                let empty = BTreeMap::new();
                let dict = merge_semantic_dict(
                    &key.canonical(),
                    &fk,
                    &empty,
                    od,
                    td,
                    fk == "buildSettings",
                    ctx,
                );
                merged.insert(fk, SemanticValue::Dict(dict));
            }
            (
                Some(SemanticValue::TargetAttributes(od)),
                Some(SemanticValue::TargetAttributes(td)),
            ) => {
                let empty = BTreeMap::new();
                let ta = merge_target_attributes(&key.canonical(), &empty, od, td, ctx);
                merged.insert(fk, SemanticValue::TargetAttributes(ta));
            }
            (Some(SemanticValue::Array(oa)), Some(SemanticValue::Array(ta))) => {
                if let Some(merged_arr) = try_merge_scalar_array(&[], oa, ta) {
                    merged.insert(fk, SemanticValue::Array(merged_arr));
                } else {
                    match ctx.pref {
                        ConflictPreference::Report => {
                            ctx.conflicts.push(SemanticConflict {
                                kind: ConflictKind::DuplicateAddDivergence,
                                subject: key.canonical(),
                                field: Some(fk.clone()),
                                base_value: None,
                                ours_value: Some(
                                    SemanticValue::Array(oa.clone()).display_summary(),
                                ),
                                theirs_value: Some(
                                    SemanticValue::Array(ta.clone()).display_summary(),
                                ),
                                description: format!(
                                    "concurrently added `{}` has divergent `{fk}` values",
                                    key.canonical()
                                ),
                                ours_object_id: None,
                                theirs_object_id: None,
                            });
                        }
                        ConflictPreference::PreferOurs => {
                            merged.insert(fk, SemanticValue::Array(oa.clone()));
                        }
                        ConflictPreference::PreferTheirs => {
                            merged.insert(fk, SemanticValue::Array(ta.clone()));
                        }
                    }
                }
            }
            (Some(o), Some(t)) => match ctx.pref {
                ConflictPreference::Report => {
                    ctx.conflicts.push(SemanticConflict {
                        kind: ConflictKind::DuplicateAddDivergence,
                        subject: key.canonical(),
                        field: Some(fk.clone()),
                        base_value: None,
                        ours_value: Some(o.display_summary()),
                        theirs_value: Some(t.display_summary()),
                        description: format!(
                            "concurrently added `{}` has divergent `{fk}` values",
                            key.canonical()
                        ),
                        ours_object_id: None,
                        theirs_object_id: None,
                    });
                }
                ConflictPreference::PreferOurs => {
                    merged.insert(fk, o.clone());
                }
                ConflictPreference::PreferTheirs => {
                    merged.insert(fk, t.clone());
                }
            },
            (None, None) => {}
        }
    }

    SemanticObject {
        isa: ours.isa.clone(),
        fields: merged,
    }
}

fn merge_value_3way(
    subject: &str,
    field_path: &str,
    bv: Option<&SemanticValue>,
    ov: Option<&SemanticValue>,
    tv: Option<&SemanticValue>,
    in_build_settings: bool,
    ctx: &mut MergeContext<'_>,
) -> Option<SemanticValue> {
    let filter_base_deleted = |list: &[SemanticKey], deleted: &HashSet<SemanticKey>| {
        let base_ref_set: HashSet<&SemanticKey> = match bv {
            Some(SemanticValue::RefList(bl)) => bl.iter().collect(),
            _ => HashSet::new(),
        };
        list.iter()
            .filter(|k| !(deleted.contains(*k) && base_ref_set.contains(*k)))
            .cloned()
            .collect::<Vec<_>>()
    };

    let needs_resurrected_reconcile = !ctx.resurrected_keys.is_empty()
        && ctx.pref != ConflictPreference::Report
        && match bv {
            Some(SemanticValue::RefList(bl)) => bl.iter().any(|k| ctx.resurrected_keys.contains(k)),
            Some(SemanticValue::TargetAttributes(bd)) => {
                bd.keys().any(|k| ctx.resurrected_keys.contains(k))
            }
            Some(SemanticValue::Dict(_)) if field_path == "attributes" => true,
            Some(SemanticValue::Array(_)) if field_path == "projectReferences" => {
                let mut refs = BTreeSet::new();
                if let Some(v) = bv {
                    v.collect_refs(&mut refs);
                }
                refs.iter().any(|k| ctx.resurrected_keys.contains(k))
            }
            _ => false,
        };

    if !needs_resurrected_reconcile {
        if ov == tv {
            return match ov {
                Some(SemanticValue::RefList(list)) => Some(SemanticValue::RefList(
                    filter_base_deleted(list, ctx.deleted_keys),
                )),
                Some(v) => Some(v.clone()),
                None => None,
            };
        }

        if ov == bv {
            return match tv {
                Some(SemanticValue::RefList(list)) => Some(SemanticValue::RefList(
                    filter_base_deleted(list, ctx.deleted_keys),
                )),
                Some(v) => Some(v.clone()),
                None => None,
            };
        }

        if tv == bv {
            return match ov {
                Some(SemanticValue::RefList(list)) => Some(SemanticValue::RefList(
                    filter_base_deleted(list, ctx.deleted_keys),
                )),
                Some(v) => Some(v.clone()),
                None => None,
            };
        }
    }

    // All three differ (or a resurrected key requires RefList reconciliation)
    match (bv, ov, tv) {
        (
            Some(SemanticValue::RefList(bl)),
            Some(SemanticValue::RefList(ol)),
            Some(SemanticValue::RefList(tl)),
        ) => Some(SemanticValue::RefList(merge_ref_list(
            subject, field_path, bl, ol, tl, ctx,
        ))),
        (None, Some(SemanticValue::RefList(ol)), Some(SemanticValue::RefList(tl))) => Some(
            SemanticValue::RefList(merge_ref_list(subject, field_path, &[], ol, tl, ctx)),
        ),
        (
            Some(SemanticValue::Dict(bd)),
            Some(SemanticValue::Dict(od)),
            Some(SemanticValue::Dict(td)),
        ) => Some(SemanticValue::Dict(merge_semantic_dict(
            subject,
            field_path,
            bd,
            od,
            td,
            in_build_settings,
            ctx,
        ))),
        (None, Some(SemanticValue::Dict(od)), Some(SemanticValue::Dict(td))) => {
            let empty = BTreeMap::new();
            Some(SemanticValue::Dict(merge_semantic_dict(
                subject,
                field_path,
                &empty,
                od,
                td,
                in_build_settings,
                ctx,
            )))
        }
        (
            Some(SemanticValue::TargetAttributes(bd)),
            Some(SemanticValue::TargetAttributes(od)),
            Some(SemanticValue::TargetAttributes(td)),
        ) => Some(SemanticValue::TargetAttributes(merge_target_attributes(
            subject, bd, od, td, ctx,
        ))),
        (
            None,
            Some(SemanticValue::TargetAttributes(od)),
            Some(SemanticValue::TargetAttributes(td)),
        ) => {
            let empty = BTreeMap::new();
            Some(SemanticValue::TargetAttributes(merge_target_attributes(
                subject, &empty, od, td, ctx,
            )))
        }
        (
            Some(SemanticValue::Array(ba)),
            Some(SemanticValue::Array(oa)),
            Some(SemanticValue::Array(ta)),
        ) => {
            if let Some(merged_arr) = try_merge_scalar_array(ba, oa, ta) {
                Some(SemanticValue::Array(merged_arr))
            } else {
                match ctx.pref {
                    ConflictPreference::Report => {
                        push_field_conflict(
                            subject,
                            field_path,
                            bv,
                            ov,
                            tv,
                            in_build_settings,
                            ctx.conflicts,
                        );
                        None
                    }
                    ConflictPreference::PreferOurs => ov.cloned(),
                    ConflictPreference::PreferTheirs => tv.cloned(),
                }
            }
        }
        (None, Some(SemanticValue::Array(oa)), Some(SemanticValue::Array(ta))) => {
            if let Some(merged_arr) = try_merge_scalar_array(&[], oa, ta) {
                Some(SemanticValue::Array(merged_arr))
            } else {
                match ctx.pref {
                    ConflictPreference::Report => {
                        push_field_conflict(
                            subject,
                            field_path,
                            bv,
                            ov,
                            tv,
                            in_build_settings,
                            ctx.conflicts,
                        );
                        None
                    }
                    ConflictPreference::PreferOurs => ov.cloned(),
                    ConflictPreference::PreferTheirs => tv.cloned(),
                }
            }
        }
        _ => match ctx.pref {
            ConflictPreference::Report => {
                push_field_conflict(
                    subject,
                    field_path,
                    bv,
                    ov,
                    tv,
                    in_build_settings,
                    ctx.conflicts,
                );
                None
            }
            ConflictPreference::PreferOurs => ov.cloned(),
            ConflictPreference::PreferTheirs => tv.cloned(),
        },
    }
}

fn push_field_conflict(
    subject: &str,
    field_path: &str,
    bv: Option<&SemanticValue>,
    ov: Option<&SemanticValue>,
    tv: Option<&SemanticValue>,
    in_build_settings: bool,
    conflicts: &mut Vec<SemanticConflict>,
) {
    let kind = if in_build_settings {
        ConflictKind::BuildSettingDivergence
    } else if bv.is_some() && (ov.is_none() || tv.is_none()) {
        ConflictKind::DeleteVsModify
    } else {
        ConflictKind::ScalarFieldDivergence
    };
    conflicts.push(SemanticConflict {
        kind,
        subject: subject.to_string(),
        field: Some(field_path.to_string()),
        base_value: bv.map(SemanticValue::display_summary),
        ours_value: ov.map(SemanticValue::display_summary),
        theirs_value: tv.map(SemanticValue::display_summary),
        description: format!("conflicting edits to `{field_path}` on `{subject}`"),
        ours_object_id: None,
        theirs_object_id: None,
    });
}

fn merge_semantic_dict(
    subject: &str,
    parent_field: &str,
    base: &BTreeMap<String, SemanticValue>,
    ours: &BTreeMap<String, SemanticValue>,
    theirs: &BTreeMap<String, SemanticValue>,
    in_build_settings: bool,
    ctx: &mut MergeContext<'_>,
) -> BTreeMap<String, SemanticValue> {
    let mut keys = BTreeSet::new();
    keys.extend(base.keys().cloned());
    keys.extend(ours.keys().cloned());
    keys.extend(theirs.keys().cloned());

    let mut out = BTreeMap::new();
    for k in keys {
        let child_path = format!("{parent_field}.{k}");
        if let Some(val) = merge_value_3way(
            subject,
            &child_path,
            base.get(&k),
            ours.get(&k),
            theirs.get(&k),
            in_build_settings || parent_field == "buildSettings",
            ctx,
        ) {
            out.insert(k, val);
        }
    }
    out
}

fn merge_target_attributes(
    subject: &str,
    base: &BTreeMap<SemanticKey, SemanticValue>,
    ours: &BTreeMap<SemanticKey, SemanticValue>,
    theirs: &BTreeMap<SemanticKey, SemanticValue>,
    ctx: &mut MergeContext<'_>,
) -> BTreeMap<SemanticKey, SemanticValue> {
    let mut keys = BTreeSet::new();
    keys.extend(base.keys().cloned());
    keys.extend(ours.keys().cloned());
    keys.extend(theirs.keys().cloned());

    let mut out = BTreeMap::new();
    for k in keys {
        let bv = base.get(&k);
        let ov = ours.get(&k);
        let tv = theirs.get(&k);
        if ctx.resurrected_keys.contains(&k) {
            match ctx.pref {
                ConflictPreference::PreferOurs => {
                    if let Some(v) = ov {
                        out.insert(k, v.clone());
                    }
                    continue;
                }
                ConflictPreference::PreferTheirs => {
                    if let Some(v) = tv {
                        out.insert(k, v.clone());
                    }
                    continue;
                }
                ConflictPreference::Report => {}
            }
        }
        if ctx.deleted_keys.contains(&k)
            && (ov == tv || (ov.is_none() && tv == bv) || (tv.is_none() && ov == bv))
        {
            continue;
        }
        let field_path = format!("attributes.TargetAttributes.{}", k.canonical());
        if let Some(val) = merge_value_3way(subject, &field_path, bv, ov, tv, false, ctx) {
            out.insert(k, val);
        }
    }
    out
}

/// Anchor-based 3-way sequence merge for Xcode object-reference arrays (`buildPhases`, `targets`,
/// `files`, `children`, etc.).
///
/// Preserves every newly added item relative to its surviving `base` anchor neighbors.
/// For strictly ordered execution lists (`buildPhases`, `buildRules`), concurrent divergent
/// insertions at the same middle anchor slot or divergent reorderings report `OrderedListConflict`;
/// concurrent distinct appends at the trailing end preserve both (`ours` before `theirs`) with a
/// structured warning; identical newly-added unnamed shell script phases deduplicate into one.
fn merge_ref_list(
    subject: &str,
    field_path: &str,
    base: &[SemanticKey],
    ours: &[SemanticKey],
    theirs: &[SemanticKey],
    ctx: &mut MergeContext<'_>,
) -> Vec<SemanticKey> {
    let strict_order = is_strict_ordered_ref_list(field_path);
    let base_set: HashSet<&SemanticKey> = base.iter().collect();
    let ours_set: HashSet<&SemanticKey> = ours.iter().collect();
    let theirs_set: HashSet<&SemanticKey> = theirs.iter().collect();

    // Base items kept by both sides (or resurrected by `pref` on the preferred side) and not
    // globally deleted form the stable anchors.
    let surviving_base_set: HashSet<&SemanticKey> = base
        .iter()
        .filter(|k| {
            !ctx.deleted_keys.contains(*k)
                && ((ours_set.contains(*k) && theirs_set.contains(*k))
                    || (ctx.pref == ConflictPreference::PreferOurs
                        && ctx.resurrected_keys.contains(*k)
                        && ours_set.contains(*k))
                    || (ctx.pref == ConflictPreference::PreferTheirs
                        && ctx.resurrected_keys.contains(*k)
                        && theirs_set.contains(*k)))
        })
        .collect();

    let dedup_anchors = |seq: &[SemanticKey]| -> Vec<SemanticKey> {
        let mut seen = HashSet::new();
        let mut res = Vec::new();
        for k in seq {
            if surviving_base_set.contains(k) && seen.insert(k) {
                res.push(k.clone());
            }
        }
        res
    };

    let b_order = dedup_anchors(base);
    let o_order = dedup_anchors(ours);
    let t_order = dedup_anchors(theirs);

    let anchors = if !ctx.resurrected_keys.is_empty() && ctx.pref != ConflictPreference::Report {
        match ctx.pref {
            ConflictPreference::PreferOurs => {
                if o_order == b_order {
                    // Use base order if ours kept base order, preserving theirs anchor moves
                    // for non-resurrected anchors.
                    if t_order.len() == b_order.len() {
                        t_order
                    } else {
                        o_order
                    }
                } else {
                    o_order
                }
            }
            ConflictPreference::PreferTheirs => {
                if t_order == b_order {
                    if o_order.len() == b_order.len() {
                        o_order
                    } else {
                        t_order
                    }
                } else {
                    t_order
                }
            }
            ConflictPreference::Report => b_order,
        }
    } else if o_order == t_order {
        o_order
    } else if o_order == b_order {
        t_order
    } else if t_order == b_order {
        o_order
    } else if strict_order {
        match ctx.pref {
            ConflictPreference::Report => {
                ctx.conflicts.push(SemanticConflict {
                    kind: ConflictKind::OrderedListConflict,
                    subject: subject.to_string(),
                    field: Some(field_path.to_string()),
                    base_value: Some(SemanticValue::RefList(b_order.clone()).display_summary()),
                    ours_value: Some(SemanticValue::RefList(o_order).display_summary()),
                    theirs_value: Some(SemanticValue::RefList(t_order).display_summary()),
                    description: format!("divergent reordering of `{field_path}` on `{subject}`"),
                    ours_object_id: None,
                    theirs_object_id: None,
                });
                b_order
            }
            ConflictPreference::PreferOurs => o_order,
            ConflictPreference::PreferTheirs => t_order,
        }
    } else {
        b_order
    };

    let anchor_pos: HashMap<&SemanticKey, usize> = anchors
        .iter()
        .enumerate()
        .map(|(idx, k)| (k, idx))
        .collect();

    // Partition newly added items into anchor slots [0..=anchors.len()], anchored to the
    // first surviving base anchor following each inserted item on that branch.
    let partition_insertions = |seq: &[SemanticKey]| -> Vec<Vec<SemanticKey>> {
        let mut slots: Vec<Vec<SemanticKey>> = vec![Vec::new(); anchors.len() + 1];
        for (idx, item) in seq.iter().enumerate() {
            if base_set.contains(item) {
                continue;
            }
            let slot = seq[idx + 1..]
                .iter()
                .find_map(|next| anchor_pos.get(next).copied())
                .unwrap_or(anchors.len());
            if !slots[slot].contains(item) {
                slots[slot].push(item.clone());
            }
        }
        slots
    };

    let mut ours_slots = partition_insertions(ours);
    let mut theirs_slots = partition_insertions(theirs);

    if strict_order {
        let mut ours_slot_of: HashMap<SemanticKey, usize> = HashMap::new();
        for (slot, items) in ours_slots.iter().enumerate() {
            for item in items {
                ours_slot_of.entry(item.clone()).or_insert(slot);
            }
        }
        let mut dedup_from_theirs: Vec<(usize, SemanticKey)> = Vec::new();
        let mut dedup_from_ours: Vec<(usize, SemanticKey)> = Vec::new();
        for (slot, items) in theirs_slots.iter().enumerate() {
            for item in items {
                if let Some(&o_slot) = ours_slot_of.get(item)
                    && o_slot != slot
                {
                    if is_content_keyed_unnamed_script(item) {
                        dedup_from_theirs.push((slot, item.clone()));
                        ctx.warnings.push(format!(
                                "deduplicated identical unnamed shell script phase `{}` inserted at different positions in `{field_path}` on `{subject}` (ours slot {o_slot}, theirs slot {slot}); kept ours position",
                                item.canonical()
                            ));
                    } else {
                        match ctx.pref {
                            ConflictPreference::Report => {
                                ctx.conflicts.push(SemanticConflict {
                                        kind: ConflictKind::OrderedListConflict,
                                        subject: subject.to_string(),
                                        field: Some(field_path.to_string()),
                                        base_value: None,
                                        ours_value: Some(format!(
                                            "{}@slot:{o_slot}",
                                            item.canonical()
                                        )),
                                        theirs_value: Some(format!(
                                            "{}@slot:{slot}",
                                            item.canonical()
                                        )),
                                        description: format!(
                                            "divergent insertion positions for `{}` in ordered list `{field_path}` on `{subject}`",
                                            item.canonical()
                                        ),
                                        ours_object_id: None,
                                        theirs_object_id: None,
                                    });
                            }
                            ConflictPreference::PreferOurs => {
                                dedup_from_theirs.push((slot, item.clone()));
                            }
                            ConflictPreference::PreferTheirs => {
                                dedup_from_ours.push((o_slot, item.clone()));
                            }
                        }
                    }
                }
            }
        }
        for (t_slot, key) in dedup_from_theirs {
            theirs_slots[t_slot].retain(|k| k != &key);
        }
        for (o_slot, key) in dedup_from_ours {
            ours_slots[o_slot].retain(|k| k != &key);
        }
    }

    let mut out = Vec::with_capacity(anchors.len() + ours.len() + theirs.len());
    let mut seen: HashSet<SemanticKey> = HashSet::new();

    for slot in 0..=anchors.len() {
        let o_ins = &ours_slots[slot];
        let t_ins = &theirs_slots[slot];

        match (o_ins.is_empty(), t_ins.is_empty()) {
            (true, true) => {}
            (false, true) => {
                for k in o_ins {
                    if seen.insert(k.clone()) {
                        out.push(k.clone());
                    }
                }
            }
            (true, false) => {
                for k in t_ins {
                    if seen.insert(k.clone()) {
                        out.push(k.clone());
                    }
                }
            }
            (false, false) if o_ins == t_ins => {
                for k in o_ins {
                    if seen.insert(k.clone()) {
                        out.push(k.clone());
                    }
                }
            }
            (false, false) => {
                if strict_order {
                    if slot == anchors.len() {
                        ctx.warnings.push(format!(
                            "both branches appended different entries to the end of `{field_path}` on `{subject}`; kept ours ({}) before theirs ({}); verify phase order if execution order matters",
                            SemanticValue::RefList(o_ins.clone()).display_summary(),
                            SemanticValue::RefList(t_ins.clone()).display_summary(),
                        ));
                        for k in o_ins.iter().chain(t_ins.iter()) {
                            if seen.insert(k.clone()) {
                                out.push(k.clone());
                            }
                        }
                    } else {
                        match ctx.pref {
                            ConflictPreference::Report => {
                                ctx.conflicts.push(SemanticConflict {
                                    kind: ConflictKind::OrderedListConflict,
                                    subject: subject.to_string(),
                                    field: Some(field_path.to_string()),
                                    base_value: None,
                                    ours_value: Some(
                                        SemanticValue::RefList(o_ins.clone()).display_summary(),
                                    ),
                                    theirs_value: Some(
                                        SemanticValue::RefList(t_ins.clone()).display_summary(),
                                    ),
                                    description: format!(
                                        "concurrent divergent insertions at the same anchor position in ordered list `{field_path}` on `{subject}`"
                                    ),
                                    ours_object_id: None,
                                    theirs_object_id: None,
                                });
                                let mut combined: BTreeSet<SemanticKey> = BTreeSet::new();
                                for k in o_ins.iter().chain(t_ins.iter()) {
                                    combined.insert(k.clone());
                                }
                                for k in combined {
                                    if seen.insert(k.clone()) {
                                        out.push(k);
                                    }
                                }
                            }
                            ConflictPreference::PreferOurs => {
                                for k in o_ins.iter().chain(t_ins.iter()) {
                                    if seen.insert(k.clone()) {
                                        out.push(k.clone());
                                    }
                                }
                            }
                            ConflictPreference::PreferTheirs => {
                                for k in t_ins.iter().chain(o_ins.iter()) {
                                    if seen.insert(k.clone()) {
                                        out.push(k.clone());
                                    }
                                }
                            }
                        }
                    }
                } else {
                    let mut combined: BTreeSet<SemanticKey> = BTreeSet::new();
                    for k in o_ins.iter().chain(t_ins.iter()) {
                        combined.insert(k.clone());
                    }
                    for k in combined {
                        if seen.insert(k.clone()) {
                            out.push(k);
                        }
                    }
                }
            }
        }

        if slot < anchors.len() {
            let anchor = &anchors[slot];
            if seen.insert(anchor.clone()) {
                out.push(anchor.clone());
            }
        }
    }

    out
}

/// Anchor-based 3-way merge for unique scalar string arrays (e.g., `membershipExceptions`,
/// `inputPaths`, `outputPaths`, `knownRegions`, `SWIFT_ACTIVE_COMPILATION_CONDITIONS`,
/// `FRAMEWORK_SEARCH_PATHS`).
///
/// Preserves surviving base elements in order, deletes elements removed on one branch, inserts
/// newly added elements relative to their surviving base anchor neighbors (handling sorted middle
/// insertions cleanly and commutatively), and conflicts if both branches divergently reorder
/// surviving base anchors or if any side contains duplicate tokens (e.g. paired `-framework` flags).
fn try_merge_scalar_array<'a>(
    base: &'a [SemanticValue],
    ours: &'a [SemanticValue],
    theirs: &'a [SemanticValue],
) -> Option<Vec<SemanticValue>> {
    fn to_unique_strs(vals: &[SemanticValue]) -> Option<Vec<&str>> {
        let mut out = Vec::with_capacity(vals.len());
        let mut seen = HashSet::with_capacity(vals.len());
        for v in vals {
            let SemanticValue::Scalar(s) = v else {
                return None;
            };
            if !seen.insert(s.as_str()) {
                return None;
            }
            out.push(s.as_str());
        }
        Some(out)
    }

    let b = to_unique_strs(base)?;
    let o = to_unique_strs(ours)?;
    let t = to_unique_strs(theirs)?;

    let base_set: HashSet<&'a str> = b.iter().copied().collect();
    let ours_set: HashSet<&'a str> = o.iter().copied().collect();
    let theirs_set: HashSet<&'a str> = t.iter().copied().collect();

    let surviving_base_set: HashSet<&'a str> = b
        .iter()
        .copied()
        .filter(|s| ours_set.contains(*s) && theirs_set.contains(*s))
        .collect();

    let extract_anchors = |seq: &[&'a str]| -> Vec<&'a str> {
        seq.iter()
            .copied()
            .filter(|s| surviving_base_set.contains(*s))
            .collect()
    };

    let b_order = extract_anchors(&b);
    let o_order = extract_anchors(&o);
    let t_order = extract_anchors(&t);

    let anchors = if o_order == t_order {
        o_order
    } else if o_order == b_order {
        t_order
    } else if t_order == b_order {
        o_order
    } else {
        return None;
    };

    let anchor_pos: HashMap<&'a str, usize> = anchors
        .iter()
        .enumerate()
        .map(|(idx, &s)| (s, idx))
        .collect();

    let partition_insertions = |seq: &[&'a str]| -> Vec<Vec<&'a str>> {
        let mut slots: Vec<Vec<&'a str>> = vec![Vec::new(); anchors.len() + 1];
        for (idx, &item) in seq.iter().enumerate() {
            if base_set.contains(item) {
                continue;
            }
            let slot = seq[idx + 1..]
                .iter()
                .find_map(|next| anchor_pos.get(next).copied())
                .unwrap_or(anchors.len());
            slots[slot].push(item);
        }
        slots
    };

    let ours_slots = partition_insertions(&o);
    let theirs_slots = partition_insertions(&t);

    let mut out: Vec<SemanticValue> = Vec::with_capacity(anchors.len() + o.len() + t.len());
    let mut seen: HashSet<&str> = HashSet::new();

    for slot in 0..=anchors.len() {
        let o_ins = &ours_slots[slot];
        let t_ins = &theirs_slots[slot];

        match (o_ins.is_empty(), t_ins.is_empty()) {
            (true, true) => {}
            (false, true) => {
                for &s in o_ins {
                    if seen.insert(s) {
                        out.push(SemanticValue::Scalar(s.to_string()));
                    }
                }
            }
            (true, false) => {
                for &s in t_ins {
                    if seen.insert(s) {
                        out.push(SemanticValue::Scalar(s.to_string()));
                    }
                }
            }
            (false, false) if o_ins == t_ins => {
                for &s in o_ins {
                    if seen.insert(s) {
                        out.push(SemanticValue::Scalar(s.to_string()));
                    }
                }
            }
            (false, false) => {
                let mut combined: BTreeSet<&str> = BTreeSet::new();
                for &s in o_ins.iter().chain(t_ins.iter()) {
                    combined.insert(s);
                }
                for s in combined {
                    if seen.insert(s) {
                        out.push(SemanticValue::Scalar(s.to_string()));
                    }
                }
            }
        }

        if slot < anchors.len() {
            let anchor = anchors[slot];
            if seen.insert(anchor) {
                out.push(SemanticValue::Scalar(anchor.to_string()));
            }
        }
    }

    Some(out)
}
