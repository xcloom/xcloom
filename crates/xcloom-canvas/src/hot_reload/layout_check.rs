use super::StoredLayoutCheck;
use std::collections::BTreeMap;
use xcloom_core::swift_syntax::{
    changed_swift_type_skeletons, extract_swift_branch_safety_surface,
};

/// Pre-compile layout diff between two versions of a Swift file via `tree-sitter-swift` CST
/// (`extract_swift_branch_safety_surface` / `changed_swift_type_skeletons` in `xcloom-core`):
/// stored properties (comma lists, wrappers, `lazy`/`weak`/`unowned`), enum cases (including
/// `indirect` and `@objc enum` raw values), non-final class vtable entries, and protocol
/// requirements. Fails closed (`requires_full_rebuild: true`) on any CST parse error, unbalanced
/// `#if`, or file exceeding `MAX_SWIFT_CST_BYTES` when `old_swift != new_swift`.
/// Only types in both versions are compared, so a new helper type added to the file still
/// hot-reloads.
pub fn detect_stored_property_layout_change(old_swift: &str, new_swift: &str) -> StoredLayoutCheck {
    if old_swift == new_swift {
        return StoredLayoutCheck::default();
    }
    let old_surface = match extract_swift_branch_safety_surface(old_swift) {
        Ok(s) => s,
        Err(err) => {
            return StoredLayoutCheck {
                requires_full_rebuild: true,
                reason: Some(format!(
                    "Swift CST parse failed on previous source (full rebuild required): {err}"
                )),
                ..StoredLayoutCheck::default()
            };
        }
    };
    let new_surface = match extract_swift_branch_safety_surface(new_swift) {
        Ok(s) => s,
        Err(err) => {
            return StoredLayoutCheck {
                requires_full_rebuild: true,
                reason: Some(format!(
                    "Swift CST parse failed on edited source (full rebuild required): {err}"
                )),
                ..StoredLayoutCheck::default()
            };
        }
    };
    let old_map = &old_surface.type_layout_skeletons;
    let new_map = &new_surface.type_layout_skeletons;
    let changed_types = changed_swift_type_skeletons(old_map, new_map);
    if changed_types.is_empty() {
        return StoredLayoutCheck::default();
    }
    let mut added_fields = Vec::new();
    let mut removed_fields = Vec::new();
    let mut modified_fields = Vec::new();
    let mut reasons = Vec::new();
    for type_name in &changed_types {
        let old_sigs = expand_member_skeleton_entries(&old_map[type_name]);
        let new_sigs = expand_member_skeleton_entries(&new_map[type_name]);
        let old_by_key: BTreeMap<String, &String> =
            old_sigs.iter().map(|s| (layout_member_key(s), s)).collect();
        let new_by_key: BTreeMap<String, &String> =
            new_sigs.iter().map(|s| (layout_member_key(s), s)).collect();
        let before = reasons.len();
        for sig in &new_sigs {
            let key = layout_member_key(sig);
            match old_by_key.get(&key) {
                None => {
                    added_fields.push(format!("{type_name}.{key}"));
                    reasons.push(format!("added '{sig}' on {type_name}"));
                }
                Some(old) if *old != sig => {
                    modified_fields.push(format!("{type_name}.{key}"));
                    let tag = if storage_modifiers(old) != storage_modifiers(sig) {
                        " [modifier_changed]"
                    } else {
                        ""
                    };
                    reasons.push(format!(
                        "modified stored property '{type_name}.{key}' ({old} -> {sig}){tag}"
                    ));
                }
                Some(_) => {}
            }
        }
        for sig in &old_sigs {
            let key = layout_member_key(sig);
            if !new_by_key.contains_key(&key) {
                removed_fields.push(format!("{type_name}.{key}"));
                reasons.push(format!("removed '{sig}' from {type_name}"));
            }
        }
        // Same members, other order: the memory layout (or table order) still moved.
        if reasons.len() == before {
            let order = |sigs: &[String]| {
                sigs.iter()
                    .map(|s| layout_member_key(s))
                    .collect::<Vec<_>>()
            };
            modified_fields.push(format!("{type_name}.<field-order>"));
            reasons.push(format!(
                "reordered members of {type_name} ({:?} -> {:?})",
                order(&old_sigs),
                order(&new_sigs)
            ));
        }
    }
    StoredLayoutCheck {
        requires_full_rebuild: true,
        reason: Some(format!(
            "stored property memory layout changed (full rebuild required): {}",
            reasons.join("; ")
        )),
        changed_types,
        added_fields,
        removed_fields,
        modified_fields,
    }
}

fn strip_cond_prefix(sig: &str) -> &str {
    if let Some(rest) = sig.strip_prefix('[')
        && let Some((_, tail)) = rest.split_once("] ")
    {
        return tail;
    }
    sig
}

/// Expand comma-separated stored property bindings (`var a : Int , b : Int` or
/// `let width , height : Double`) into per-binding diagnostic entries so `added_fields` /
/// `removed_fields` / `modified_fields` report individual field names cleanly.
fn expand_member_skeleton_entries(sigs: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(sigs.len());
    for sig in sigs {
        let body = strip_cond_prefix(sig);
        let cond_prefix = &sig[..sig.len() - body.len()];
        let words: Vec<&str> = body.split_whitespace().collect();
        let Some(kw_pos) = words.iter().position(|w| *w == "let" || *w == "var") else {
            out.push(sig.clone());
            continue;
        };
        if matches!(
            words.first(),
            Some(&"vtable" | &"witness" | &"protocol" | &"type-header" | &"type-full")
        ) {
            out.push(sig.clone());
            continue;
        }
        let prefix = words[..=kw_pos].join(" ");
        let tail = &words[kw_pos + 1..];
        let mut parts: Vec<Vec<&str>> = vec![Vec::new()];
        let mut depth = 0i32;
        for &tok in tail {
            match tok {
                "(" | "[" | "<" | "{" => {
                    depth += 1;
                    parts.last_mut().unwrap().push(tok);
                }
                ")" | "]" | ">" | "}" => {
                    depth = (depth - 1).max(0);
                    parts.last_mut().unwrap().push(tok);
                }
                "," if depth == 0 => parts.push(Vec::new()),
                _ => parts.last_mut().unwrap().push(tok),
            }
        }
        if parts.len() <= 1 {
            out.push(sig.clone());
            continue;
        }
        // Propagate shared trailing type annotation (`let width , height : Double`).
        let mut inherited_type: Option<String> = None;
        let mut expanded: Vec<String> = Vec::with_capacity(parts.len());
        for part in parts.iter().rev() {
            if let Some(colon) = part.iter().position(|w| *w == ":") {
                inherited_type = Some(part[colon..].join(" "));
                expanded.push(format!("{cond_prefix}{prefix} {}", part.join(" ")));
            } else if !part.contains(&"=")
                && let Some(ref ty) = inherited_type
            {
                expanded.push(format!("{cond_prefix}{prefix} {} {ty}", part.join(" ")));
            } else {
                inherited_type = None;
                expanded.push(format!("{cond_prefix}{prefix} {}", part.join(" ")));
            }
        }
        expanded.reverse();
        out.extend(expanded);
    }
    out
}

/// The member a layout signature describes: the property name for `let`/`var`, `case <name>`
/// for an enum case, `type-header` for nominal type headers, or the whole signature otherwise.
fn layout_member_key(sig: &str) -> String {
    let body = strip_cond_prefix(sig);
    let words: Vec<&str> = body.split_whitespace().collect();
    if matches!(words.first(), Some(&"type-header")) {
        return "type-header".to_string();
    }
    if let Some(pos) = words.iter().position(|w| *w == "let" || *w == "var")
        && !matches!(
            words.first(),
            Some(&"vtable" | &"witness" | &"protocol" | &"type-full")
        )
        && let Some(name) = words.get(pos + 1)
    {
        return name.trim_end_matches(':').to_string();
    }
    if let Some(pos) = words.iter().position(|w| *w == "case")
        && let Some(name) = words.get(pos + 1)
    {
        let name: String = name
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        return format!("case {name}");
    }
    sig.to_string()
}

/// `lazy`, `weak`, `unowned(...)` before `let`/`var`: changing them changes the backing storage.
fn storage_modifiers(sig: &str) -> Vec<&str> {
    strip_cond_prefix(sig)
        .split_whitespace()
        .take_while(|w| *w != "let" && *w != "var")
        .filter(|w| !w.starts_with('@'))
        .collect()
}
