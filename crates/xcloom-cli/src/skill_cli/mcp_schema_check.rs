//! Strict MCP schema/parameter/action parity and nested CLI subcommand checks for `xcloom skill check`.

#[cfg(feature = "cloud-server")]
use clap::Subcommand;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Default)]
pub(super) struct DocumentedToolRow {
    pub properties: BTreeSet<String>,
    pub prop_enums: BTreeMap<String, BTreeSet<String>>,
}

/// Split a Markdown table line into trimmed cell contents, respecting escaped `\|`.
fn split_markdown_table_row(line: &str) -> Option<Vec<String>> {
    let trimmed = line.trim();
    if !trimmed.starts_with('|') || !trimmed.ends_with('|') {
        return None;
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    let mut cells = Vec::new();
    let mut cur = String::new();
    let mut chars = inner.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' && chars.peek() == Some(&'|') {
            chars.next();
            cur.push('|');
        } else if c == '|' {
            cells.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(c);
        }
    }
    cells.push(cur.trim().to_string());
    Some(cells)
}

fn is_prop_ident(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b == b'_')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

fn extract_backticked_tokens(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '`' {
            let mut tok = String::new();
            for ch in chars.by_ref() {
                if ch == '`' {
                    out.push(tok);
                    break;
                }
                tok.push(ch);
            }
        }
    }
    out
}

/// Extract the `xcloom_*` MCP tool name from column 0 of an MCP reference table row.
fn parse_tool_name_cell(cell: &str) -> Option<String> {
    extract_backticked_tokens(cell)
        .into_iter()
        .find(|t| t.starts_with("xcloom_") && is_prop_ident(t))
}

/// Parse column 1 (`Key JSON inputSchema Properties`) into property names and enum value sets.
fn parse_properties_cell(cell: &str) -> DocumentedToolRow {
    let mut row = DocumentedToolRow::default();
    let bytes = cell.as_bytes();
    let mut i = 0usize;
    let mut paren_depth = 0usize;
    let mut paren_start = 0usize;
    let mut last_prop: Option<String> = None;

    while i < bytes.len() {
        match bytes[i] {
            b'`' if paren_depth == 0 => {
                let start = i + 1;
                i += 1;
                while i < bytes.len() && bytes[i] != b'`' {
                    i += 1;
                }
                if i < bytes.len() {
                    let raw = cell[start..i].trim();
                    let cleaned = raw.trim_end_matches('*');
                    if is_prop_ident(cleaned) {
                        row.properties.insert(cleaned.to_string());
                        last_prop = Some(cleaned.to_string());
                    }
                    i += 1;
                }
            }
            b'(' => {
                if paren_depth == 0 {
                    paren_start = i + 1;
                }
                paren_depth += 1;
                i += 1;
            }
            b')' => {
                if paren_depth > 0 {
                    paren_depth -= 1;
                    if paren_depth == 0 {
                        let paren_body = &cell[paren_start..i];
                        parse_paren_clause(paren_body, last_prop.as_deref(), &mut row);
                    }
                }
                i += 1;
            }
            _ => i += 1,
        }
    }

    row
}

fn parse_paren_clause(paren_body: &str, last_prop: Option<&str>, row: &mut DocumentedToolRow) {
    let lower = paren_body.to_ascii_lowercase();
    if let Some(idx) = lower.find("also accepted:") {
        let tail = &paren_body[idx + "also accepted:".len()..];
        for tok in extract_backticked_tokens(tail) {
            let cleaned = tok.trim().trim_end_matches('*');
            if is_prop_ident(cleaned) {
                row.properties.insert(cleaned.to_string());
            }
        }
        return;
    }

    let Some(prop) = last_prop else {
        return;
    };

    for tok in extract_backticked_tokens(paren_body) {
        if tok.contains('|') {
            for part in tok.split('|') {
                let val = part.trim();
                if val.is_empty() || val.starts_with('<') || val.contains("..=") {
                    continue;
                }
                row.prop_enums
                    .entry(prop.to_string())
                    .or_default()
                    .insert(val.to_string());
            }
        }
    }

    if let Some(idx) = lower.find(", also ") {
        let tail = &paren_body[idx + ", also ".len()..];
        for tok in extract_backticked_tokens(tail) {
            let val = tok.trim();
            if !val.is_empty() && !val.contains('|') && !val.starts_with('<') {
                row.prop_enums
                    .entry(prop.to_string())
                    .or_default()
                    .insert(val.to_string());
            }
        }
    }
}

/// Extract all `| \`xcloom_*\` | <properties> | ... |` rows from the skill corpus.
pub(super) fn parse_mcp_reference_table(
    corpus: &str,
) -> (BTreeMap<String, DocumentedToolRow>, Vec<String>) {
    let mut rows: BTreeMap<String, DocumentedToolRow> = BTreeMap::new();
    let mut errors = Vec::new();
    let mut in_fenced_code = false;
    for line in corpus.lines() {
        if line.trim_start().starts_with("```") {
            in_fenced_code = !in_fenced_code;
            continue;
        }
        if in_fenced_code {
            continue;
        }
        let Some(cells) = split_markdown_table_row(line) else {
            continue;
        };
        if cells.len() < 3 {
            continue;
        }
        let Some(tool_name) = parse_tool_name_cell(&cells[0]) else {
            continue;
        };
        let parsed = parse_properties_cell(&cells[1]);
        if rows.insert(tool_name.clone(), parsed).is_some() {
            errors.push(format!(
                "duplicate MCP reference table row for '{tool_name}' in skills/xcloom/"
            ));
        }
    }
    (rows, errors)
}

fn schema_enum_values(prop_schema: &Value) -> Option<BTreeSet<String>> {
    let mut vals = BTreeSet::new();
    if let Some(arr) = prop_schema["enum"].as_array() {
        for v in arr.iter().filter_map(Value::as_str) {
            vals.insert(v.to_string());
        }
    }
    if let Some(branches) = prop_schema["anyOf"].as_array() {
        for b in branches {
            if let Some(arr) = b["enum"].as_array() {
                for v in arr.iter().filter_map(Value::as_str) {
                    vals.insert(v.to_string());
                }
            }
        }
    }
    (!vals.is_empty()).then_some(vals)
}

fn enum_value_matches_documented(schema_val: &str, doc_vals: &BTreeSet<String>) -> bool {
    if doc_vals.contains(schema_val) {
        return true;
    }
    doc_vals.iter().any(|d| {
        d.strip_suffix('*')
            .is_some_and(|prefix| !prefix.is_empty() && schema_val.starts_with(prefix))
    })
}

/// Strictly validate that every compiled MCP tool's properties, required args, and `action`/enum
/// values match the `skills/xcloom/` MCP reference table in both directions.
pub(super) fn check_mcp_schema_parity(corpus: &str, tools_schema: &Value) -> Vec<String> {
    let (doc_rows, mut errors) = parse_mcp_reference_table(corpus);
    let Some(tools) = tools_schema.as_array() else {
        errors.push("mcp_tools_schema() did not return an array".to_string());
        return errors;
    };

    for tool in tools {
        let Some(tool_name) = tool["name"].as_str() else {
            continue;
        };
        let Some(row) = doc_rows.get(tool_name) else {
            errors.push(format!(
                "MCP tool '{tool_name}' has no reference table row in skills/xcloom/"
            ));
            continue;
        };
        let Some(schema_props) = tool["inputSchema"]["properties"].as_object() else {
            continue;
        };

        // 1. Every property documented in skills/xcloom/ must exist in schema.rs (prevents -32602).
        for doc_prop in &row.properties {
            if !schema_props.contains_key(doc_prop.as_str())
                && !crate::mcp_server::is_known_arg_alias(tool_name, doc_prop)
            {
                errors.push(format!(
                    "skills/xcloom/ documents MCP property '{tool_name}.{doc_prop}' absent from mcp_tools_schema() (callers hit -32602)"
                ));
            }
        }

        // 2. Every non-`full_output` property in schema.rs must be documented in the table row.
        for schema_prop in schema_props.keys() {
            if schema_prop == "full_output" {
                continue;
            }
            if !row.properties.contains(schema_prop.as_str()) {
                errors.push(format!(
                    "mcp_tools_schema() defines '{tool_name}.{schema_prop}' missing from skills/xcloom/ MCP reference table"
                ));
            }
        }

        // 3. Every required schema property must appear in the table row.
        if let Some(req_arr) = tool["inputSchema"]["required"].as_array() {
            for req in req_arr.iter().filter_map(Value::as_str) {
                if !row.properties.contains(req) {
                    errors.push(format!(
                        "required MCP property '{tool_name}.{req}' is missing from skills/xcloom/ MCP reference table"
                    ));
                }
            }
        }

        // 4. Every documented enum value must exist in schema.rs.
        for (prop, doc_vals) in &row.prop_enums {
            let Some(prop_schema) = schema_props.get(prop.as_str()) else {
                continue;
            };
            let Some(valid_vals) = schema_enum_values(prop_schema) else {
                continue;
            };
            for doc_val in doc_vals {
                if let Some(prefix) = doc_val.strip_suffix('*') {
                    if !valid_vals.iter().any(|v| v.starts_with(prefix)) {
                        errors.push(format!(
                            "skills/xcloom/ documents enum wildcard '{doc_val}' for '{tool_name}.{prop}' matching no value in mcp_tools_schema()"
                        ));
                    }
                } else if !valid_vals.contains(doc_val.as_str()) {
                    errors.push(format!(
                        "skills/xcloom/ documents enum value '{doc_val}' for '{tool_name}.{prop}' absent from mcp_tools_schema()"
                    ));
                }
            }
        }

        // 5. Every schema `action` enum value must be documented in the table row.
        if let Some(action_schema) = schema_props.get("action")
            && let Some(schema_actions) = schema_enum_values(action_schema)
        {
            let doc_actions = row.prop_enums.get("action");
            for act in &schema_actions {
                let covered =
                    doc_actions.is_some_and(|set| enum_value_matches_documented(act, set));
                if !covered {
                    errors.push(format!(
                            "mcp_tools_schema() defines action '{tool_name}(action={act})' missing from skills/xcloom/ MCP reference table"
                        ));
                }
            }
        }
    }

    errors
}

/// Verify that critical nested subcommands (such as `xcloom server keys rotate-reencrypt` when
/// `cloud-server` is compiled) are documented in `skills/xcloom/`.
///
/// Augments `ServerSub` directly instead of building the full 70-command `Cli::command()` tree
/// so this stays safe on 2 MiB tokio worker stacks.
#[inline(never)]
pub(super) fn check_nested_cli_subcommands(corpus: &str) -> Vec<String> {
    #[cfg(not(feature = "cloud-server"))]
    {
        let _ = corpus;
        Vec::new()
    }
    #[cfg(feature = "cloud-server")]
    {
        let mut errors = Vec::new();
        let mut server_cmd = <crate::args::ServerSub as Subcommand>::augment_subcommands(
            clap::Command::new("server"),
        );
        server_cmd.build();
        for sub in server_cmd.get_subcommands() {
            if sub.is_hide_set() || sub.get_name() == "help" {
                continue;
            }
            let sub_name = sub.get_name();
            let nested: Vec<&str> = sub
                .get_subcommands()
                .filter(|leaf| !leaf.is_hide_set() && leaf.get_name() != "help")
                .map(|leaf| leaf.get_name())
                .collect();
            if sub_name == "keys" {
                for leaf in nested {
                    let phrase = format!("xcloom server {sub_name} {leaf}");
                    if !corpus.contains(&phrase) {
                        errors.push(format!(
                            "nested CLI subcommand `{phrase}` is missing from skills/xcloom/"
                        ));
                    }
                }
            } else {
                let group_phrase = format!("xcloom server {sub_name}");
                let alt_phrase = format!("`{sub_name} ");
                if !corpus.contains(&group_phrase) && !corpus.contains(&alt_phrase) {
                    errors.push(format!(
                        "nested CLI subcommand group `{group_phrase}` is missing from skills/xcloom/"
                    ));
                }
            }
        }
        errors
    }
}

/// Verify that the Fallback PR Attribution table in `skills/xcloom/references/build-and-cluster.md`
/// matches `xcloom_direct::unsupported::all_fallback_rules()` in both directions, and that the
/// shipped B-1 Direct `cache_report` fields are documented.
pub(super) fn check_fallback_attribution_skill_parity(corpus: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let mut in_fenced_code = false;
    let mut in_fallback_table = false;
    let mut doc_rules: BTreeMap<String, String> = BTreeMap::new();

    for line in corpus.lines() {
        if line.trim_start().starts_with("```") {
            in_fenced_code = !in_fenced_code;
            continue;
        }
        if in_fenced_code {
            continue;
        }
        let Some(cells) = split_markdown_table_row(line) else {
            in_fallback_table = false;
            continue;
        };
        if cells.len() >= 3
            && cells[0].eq_ignore_ascii_case("Fallback Code")
            && cells[1].eq_ignore_ascii_case("PR Attribution")
        {
            in_fallback_table = true;
            continue;
        }
        if !in_fallback_table {
            continue;
        }
        if cells
            .iter()
            .all(|c| c.chars().all(|ch| ch == '-' || ch == ':' || ch == ' '))
        {
            continue;
        }
        let Some(code) = extract_backticked_tokens(&cells[0]).into_iter().next() else {
            continue;
        };
        let Some(attr) = extract_backticked_tokens(&cells[1]).into_iter().next() else {
            errors.push(format!(
                "Fallback PR Attribution table row for '{code}' is missing a backticked PR Attribution value"
            ));
            continue;
        };
        if doc_rules.insert(code.clone(), attr).is_some() {
            errors.push(format!(
                "duplicate Fallback PR Attribution table row for '{code}' in skills/xcloom/"
            ));
        }
    }

    if doc_rules.is_empty() {
        errors.push(
            "skills/xcloom/ is missing the `| Fallback Code | PR Attribution | ... |` table synced from xcloom-direct/src/unsupported.rs"
                .to_string(),
        );
        return errors;
    }

    for rule in xcloom_direct::all_fallback_rules() {
        match doc_rules.get(rule.code) {
            None => errors.push(format!(
                "xcloom-direct fallback code '{}' (attribution={}) is missing from skills/xcloom/ Fallback PR Attribution table",
                rule.code,
                rule.attribution.as_str()
            )),
            Some(doc_attr) if doc_attr != rule.attribution.as_str() => errors.push(format!(
                "fallback code '{}' attribution drifted: skills/xcloom/ says '{}' but xcloom-direct/src/unsupported.rs says '{}'",
                rule.code,
                doc_attr,
                rule.attribution.as_str()
            )),
            Some(_) => {}
        }
    }

    for (doc_code, doc_attr) in &doc_rules {
        if xcloom_direct::lookup_fallback_rule(doc_code).is_err() {
            errors.push(format!(
                "skills/xcloom/ documents unknown fallback code '{doc_code}' (attribution={doc_attr}) absent from xcloom-direct/src/unsupported.rs"
            ));
        }
    }

    for field in [
        "action_diffs",
        "action_breakdowns_truncated",
        "ledger_unavailable",
    ] {
        let needle = format!("`{field}`");
        if !corpus.contains(&needle) {
            errors.push(format!(
                "Direct Engine cache_report field `{field}` is missing from skills/xcloom/"
            ));
        }
    }

    errors
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn catches_documented_property_and_action_absent_from_schema() {
        let schema = json!([
            {
                "name": "xcloom_demo",
                "inputSchema": {
                    "type": "object",
                    "required": ["action"],
                    "properties": {
                        "action": {"type": "string", "enum": ["start", "stop"]},
                        "room_id": {"type": "string"},
                        "full_output": {"type": "boolean"}
                    }
                }
            }
        ]);
        let doc = "| `xcloom_demo` | `action*` (`start\\|stop\\|approve`), `room_id`, `ghost_param` | desc |";
        let errs = check_mcp_schema_parity(doc, &schema);
        assert!(
            errs.iter().any(|e| e.contains("xcloom_demo.ghost_param")),
            "expected missing property error, got: {errs:?}"
        );
        assert!(
            errs.iter()
                .any(|e| e.contains("approve") && e.contains("xcloom_demo.action")),
            "expected missing action error, got: {errs:?}"
        );
    }

    #[test]
    fn catches_schema_property_and_action_missing_from_skill_table() {
        let schema = json!([
            {
                "name": "xcloom_demo",
                "inputSchema": {
                    "type": "object",
                    "required": ["action"],
                    "properties": {
                        "action": {"type": "string", "enum": ["start", "stop", "approve"]},
                        "room_id": {"type": "string"},
                        "accept_device": {"type": "string"},
                        "full_output": {"type": "boolean"}
                    }
                }
            }
        ]);
        let doc = "| `xcloom_demo` | `action*` (`start\\|stop`), `room_id` | desc |";
        let errs = check_mcp_schema_parity(doc, &schema);
        assert!(
            errs.iter().any(|e| e.contains("xcloom_demo.accept_device")),
            "expected undocumented schema property error, got: {errs:?}"
        );
        assert!(
            errs.iter()
                .any(|e| e.contains("xcloom_demo(action=approve)")),
            "expected undocumented schema action error, got: {errs:?}"
        );
    }

    #[test]
    fn catches_also_accepted_and_also_action_clauses_when_missing_from_schema() {
        let schema = json!([
            {
                "name": "xcloom_demo",
                "inputSchema": {
                    "type": "object",
                    "required": ["action"],
                    "properties": {
                        "action": {"type": "string", "enum": ["start"]},
                        "room_id": {"type": "string"},
                        "full_output": {"type": "boolean"}
                    }
                }
            }
        ]);
        let doc = "| `xcloom_demo` | `action*` (`start`, also `approve`), `room_id` (also accepted: `chain`, `accept_device`) | desc |";
        let errs = check_mcp_schema_parity(doc, &schema);
        assert!(
            errs.iter().any(|e| e.contains("xcloom_demo.chain")),
            "{errs:?}"
        );
        assert!(
            errs.iter().any(|e| e.contains("xcloom_demo.accept_device")),
            "{errs:?}"
        );
        assert!(
            errs.iter()
                .any(|e| e.contains("approve") && e.contains("xcloom_demo.action")),
            "{errs:?}"
        );
    }

    #[test]
    fn fallback_attribution_skill_parity_catches_missing_unknown_and_drifted_codes() {
        let mut valid_table = String::from(
            "| Fallback Code | PR Attribution | Category | Owner Action |\n| --- | --- | --- | --- |\n",
        );
        for rule in xcloom_direct::all_fallback_rules() {
            valid_table.push_str(&format!(
                "| `{}` | `{}` | `{}` | {} |\n",
                rule.code,
                rule.attribution.as_str(),
                rule.category,
                rule.owner_action
            ));
        }
        valid_table.push_str(
            "\nDirect `cache_report`: `action_diffs`, `action_breakdowns_truncated`, `ledger_unavailable`.\n",
        );
        let ok_errs = check_fallback_attribution_skill_parity(&valid_table);
        assert!(ok_errs.is_empty(), "expected zero drift, got: {ok_errs:?}");

        // Negative fixture 1: drop one real code (`unmodeled-setting`).
        let missing_code = valid_table
            .lines()
            .filter(|l| !l.starts_with("| `unmodeled-setting` |"))
            .collect::<Vec<_>>()
            .join("\n");
        let missing_errs = check_fallback_attribution_skill_parity(&missing_code);
        assert!(
            missing_errs
                .iter()
                .any(|e| e.contains("unmodeled-setting") && e.contains("missing")),
            "{missing_errs:?}"
        );

        // Negative fixture 2: wrong attribution bucket for `unmodeled-setting`.
        let wrong_attr = valid_table.replacen(
            "| `unmodeled-setting` | `xcloom_pr` |",
            "| `unmodeled-setting` | `app_repo_docs` |",
            1,
        );
        let wrong_errs = check_fallback_attribution_skill_parity(&wrong_attr);
        assert!(
            wrong_errs
                .iter()
                .any(|e| e.contains("unmodeled-setting") && e.contains("drifted")),
            "{wrong_errs:?}"
        );

        // Negative fixture 3: unknown/unmapped code in skills table.
        let extra_unknown = valid_table.replacen(
            "\nDirect `cache_report`:",
            "| `invented-bogus-code` | `xcloom_pr` | `bogus` | fix |\n\nDirect `cache_report`:",
            1,
        );
        let unknown_errs = check_fallback_attribution_skill_parity(&extra_unknown);
        assert!(
            unknown_errs
                .iter()
                .any(|e| e.contains("invented-bogus-code") && e.contains("unknown fallback code")),
            "{unknown_errs:?}"
        );

        // Negative fixture 4: missing B-1 cache_report field (`ledger_unavailable`).
        let missing_b1 = valid_table.replace("`ledger_unavailable`", "");
        let b1_errs = check_fallback_attribution_skill_parity(&missing_b1);
        assert!(
            b1_errs.iter().any(|e| e.contains("ledger_unavailable")),
            "{b1_errs:?}"
        );
    }
}
