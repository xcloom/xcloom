use super::*;

/// Extract a minimal self-verifying [`ParsedRuleStore`] slice covering `seed_options` plus
/// every transitively referenced option, `AppearsAfter` predecessor, helper option, and
/// external default required to certify and evaluate those options identically to the full
/// Xcode specification set.
pub(crate) fn extract_rule_store_slice(
    store: &ParsedRuleStore,
    seed_options: &[&str],
) -> ParsedRuleStore {
    let mut selected_options: BTreeSet<String> =
        seed_options.iter().map(|s| (*s).to_string()).collect();
    let mut selected_helpers: BTreeSet<String> = BTreeSet::new();
    let mut selected_externals: BTreeSet<String> = BTreeSet::new();

    loop {
        let mut added = false;
        let current_opts: Vec<String> = selected_options.iter().cloned().collect();
        for name in current_opts {
            let Some(entry) = store.options.get(&name) else {
                continue;
            };
            let mut cursor = entry.appears_after();
            let mut visited = BTreeSet::new();
            visited.insert(name.as_str());
            while let Some(after) = cursor {
                if !visited.insert(after) {
                    break;
                }
                if store.options.contains_key(after) && selected_options.insert(after.to_string()) {
                    added = true;
                }
                cursor = store.options.get(after).and_then(|e| e.appears_after());
            }

            let mut exact = BTreeSet::new();
            let mut prefixes = BTreeSet::new();
            for def in &entry.defs {
                collect_spec_dict_macro_refs(&def.dict, &[], &mut exact, &mut prefixes);
            }
            let (mh, me) = expand_stored_closures(
                Some(name.as_str()),
                &mut exact,
                &mut prefixes,
                &store.helpers,
                &store.externals,
            );
            for h in mh {
                if selected_helpers.insert(h) {
                    added = true;
                }
            }
            for e in me {
                if selected_externals.insert(e) {
                    added = true;
                }
            }
            for var in &exact {
                if store.options.contains_key(var) && selected_options.insert(var.clone()) {
                    added = true;
                }
            }
        }
        if !added {
            break;
        }
    }

    ParsedRuleStore {
        options: store
            .options
            .iter()
            .filter(|(k, _)| selected_options.contains(k.as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        blocks: Vec::new(),
        helpers: store
            .helpers
            .iter()
            .filter(|(k, _)| selected_helpers.contains(k.as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        externals: store
            .externals
            .iter()
            .filter(|(k, _)| selected_externals.contains(k.as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
    }
}

/// Render a [`ParsedRuleStore`] as deterministic, line-per-entry JSON so diffs stay localized
/// to individual options/helpers/externals without multi-thousand-line pretty-print whitespace.
pub(crate) fn render_rule_store_snapshot_json(store: &ParsedRuleStore) -> String {
    fn write_map<V: Serialize>(
        out: &mut String,
        label: &str,
        map: &BTreeMap<String, V>,
        last: bool,
    ) {
        out.push_str(&format!("  \"{label}\": {{\n"));
        let len = map.len();
        for (idx, (k, v)) in map.iter().enumerate() {
            let key_json = serde_json::to_string(k).expect("serialize key");
            let val_json = serde_json::to_string(v).expect("serialize value");
            out.push_str("    ");
            out.push_str(&key_json);
            out.push_str(": ");
            out.push_str(&val_json);
            if idx + 1 < len {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str(if last { "  }\n" } else { "  },\n" });
    }

    let mut out = String::from("{\n");
    write_map(&mut out, "options", &store.options, false);
    write_map(&mut out, "helpers", &store.helpers, false);
    write_map(&mut out, "externals", &store.externals, true);
    out.push_str("}\n");
    out
}
