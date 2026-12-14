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
    let doc =
        "| `xcloom_demo` | `action*` (`start\\|stop\\|approve`), `room_id`, `ghost_param` | desc |";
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
