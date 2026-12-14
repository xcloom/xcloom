//! Declarative E2E YAML replay flow generation for failing UX explore edges and nodes.

use super::sanitize::sanitize_path_component_id;
use crate::e2e::{
    parse_e2e_flow_yaml, E2eAssertStep, E2eFlowSpec, E2eLaunchStep, E2eStep, E2eTapStep,
};
use crate::ux_explore::audit::{
    UxExploreEdge, UxExploreGraph, UxFinding, UxReplayStep, UxStateNode,
};
use anyhow::{bail, Context, Result};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug)]
pub(super) struct EmittedReplayFlow {
    pub(super) target_key: String,
    pub(super) filename: String,
    pub(super) rel_path: String,
    pub(super) yaml: String,
}

/// Strip all libyaml line-break characters (`\n`, `\r`, `\u{0085}`, `\u{2028}`, `\u{2029}`) and NUL
/// so untrusted app strings can never break out of a YAML comment line or inject keys.
fn sanitize_yaml_line(raw: &str) -> String {
    raw.chars()
        .map(|c| match c {
            '\n' | '\r' | '\u{0085}' | '\u{2028}' | '\u{2029}' | '\0' => ' ',
            other => other,
        })
        .collect()
}

fn tap_step_from_replay(step: &UxReplayStep) -> E2eStep {
    let sel = sanitize_yaml_line(step.selector.trim());
    if !sel.trim().is_empty() {
        E2eStep::Tap(E2eTapStep {
            target: Some(sel),
            settle: Some("stable".to_string()),
            ..Default::default()
        })
    } else {
        E2eStep::Tap(E2eTapStep {
            point: Some([step.tap_x, step.tap_y]),
            settle: Some("stable".to_string()),
            ..Default::default()
        })
    }
}

fn tap_step_from_edge(edge: &UxExploreEdge) -> E2eStep {
    let sel = sanitize_yaml_line(edge.target_selector.trim());
    if !sel.trim().is_empty() {
        E2eStep::Tap(E2eTapStep {
            target: Some(sel),
            settle: Some("stable".to_string()),
            ..Default::default()
        })
    } else {
        E2eStep::Tap(E2eTapStep {
            point: Some(edge.tap_point),
            settle: Some("stable".to_string()),
            ..Default::default()
        })
    }
}

/// UX replay flow as written to disk; field order is the order in the output file.
#[derive(Serialize)]
struct ReplayFlowYaml {
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    app: Option<String>,
    steps: Vec<ReplayStepYaml>,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum ReplayStepYaml {
    Launch(String),
    Tap {
        #[serde(skip_serializing_if = "Option::is_none")]
        target: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        point: Option<[f64; 2]>,
        #[serde(skip_serializing_if = "Option::is_none")]
        settle: Option<String>,
    },
    Assert {
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        no_crashes: bool,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        no_error_logs: bool,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        no_truncation: bool,
    },
}

fn render_e2e_replay_yaml(spec: &E2eFlowSpec, comment_lines: &[String]) -> Result<String> {
    let mut steps = Vec::with_capacity(spec.steps.len());
    for step in &spec.steps {
        steps.push(match step {
            E2eStep::Launch(l) => match &l.bundle_id {
                Some(b) if !b.trim().is_empty() => {
                    ReplayStepYaml::Launch(sanitize_yaml_line(b.trim()))
                }
                _ => bail!("replay flow launch step requires a non-empty bundle_id"),
            },
            E2eStep::Tap(t) => {
                let (target, point) = match (&t.target, t.point) {
                    (Some(target), _) => (Some(sanitize_yaml_line(target)), None),
                    (None, Some(point)) => (None, Some(point)),
                    (None, None) => bail!("replay flow tap step requires target or point"),
                };
                ReplayStepYaml::Tap {
                    target,
                    point,
                    settle: t.settle.as_deref().map(sanitize_yaml_line),
                }
            }
            E2eStep::Assert(a) => ReplayStepYaml::Assert {
                no_crashes: a.no_crashes,
                no_error_logs: a.no_error_logs,
                no_truncation: a.no_truncation,
            },
            other => {
                bail!(
                    "unsupported step op '{}' in UX replay flow exporter",
                    other.op_name()
                );
            }
        });
    }
    let flow = ReplayFlowYaml {
        name: spec.name.as_deref().map(sanitize_yaml_line),
        app: spec.app.as_deref().map(sanitize_yaml_line),
        steps,
    };

    let mut header = String::new();
    for line in comment_lines {
        header.push_str("# ");
        header.push_str(&sanitize_yaml_line(line));
        header.push('\n');
    }
    let body = serde_saphyr::to_string(&flow).context("serializing E2E replay flow YAML")?;
    let yaml = format!("{header}{body}");
    // Self-check every generated YAML file against the real E2E schema parser.
    let _ = parse_e2e_flow_yaml(&yaml, None)
        .context("validating generated E2E replay YAML against schema")?;
    Ok(yaml)
}

fn edge_is_failing(edge: &UxExploreEdge) -> bool {
    edge.status != "ok"
        || edge.dead_tap
        || !edge.crashes.is_empty()
        || edge
            .findings
            .iter()
            .any(|f| f.severity.eq_ignore_ascii_case("error"))
}

fn node_has_error_findings(node: &UxStateNode, top_findings: &[UxFinding]) -> bool {
    node.findings
        .iter()
        .any(|f| f.severity.eq_ignore_ascii_case("error"))
        || node.variant_checks.iter().any(|vc| {
            vc.error.is_some()
                || vc
                    .findings
                    .iter()
                    .any(|f| f.severity.eq_ignore_ascii_case("error"))
        })
        || top_findings.iter().any(|f| {
            f.severity.eq_ignore_ascii_case("error")
                && f.edge_id.is_none()
                && f.node_id.as_deref() == Some(node.id.as_str())
        })
}

fn collect_edge_assertions_and_notes(edge: &UxExploreEdge) -> (E2eAssertStep, Vec<String>) {
    let mut assert_step = E2eAssertStep {
        no_crashes: true,
        no_error_logs: !edge.oslog_errors.is_empty()
            || !edge.crashes.is_empty()
            || edge
                .findings
                .iter()
                .any(|f| f.code.eq_ignore_ascii_case("OSLOG_ERROR")),
        no_truncation: edge
            .findings
            .iter()
            .any(|f| f.code.eq_ignore_ascii_case("TEXT_TRUNCATION")),
        ..Default::default()
    };
    let mut manual_codes: BTreeSet<String> = BTreeSet::new();
    if edge.dead_tap {
        manual_codes.insert("DEAD_TAP (use `xcloom sim tap --wait-change` or `xcloom ux explore` to assert screen delta)".to_string());
    }
    if edge.status != "ok" && edge.status != "crashed" {
        manual_codes.insert(format!("edge status={}", edge.status));
    }
    for f in &edge.findings {
        let code = f.code.as_str();
        if code.eq_ignore_ascii_case("TEXT_TRUNCATION") {
            assert_step.no_truncation = true;
        } else if !matches!(code, "APP_CRASH" | "OSLOG_ERROR" | "DEAD_TAP") {
            manual_codes.insert(code.to_string());
        }
    }
    let mut notes = Vec::new();
    if !manual_codes.is_empty() {
        let list: Vec<String> = manual_codes.into_iter().collect();
        notes.push(format!(
            "Verification scope: E2E checks launch/navigation + crash/log/truncation assertions; re-verify {} via `xcloom ux explore` or `xcloom matrix`.",
            list.join(", ")
        ));
    }
    (assert_step, notes)
}

fn collect_node_assertions_and_notes(
    node: &UxStateNode,
    top_findings: &[UxFinding],
) -> (E2eAssertStep, Vec<String>) {
    let mut all_node_findings: Vec<&UxFinding> = node.findings.iter().collect();
    for vc in &node.variant_checks {
        all_node_findings.extend(vc.findings.iter());
    }
    for f in top_findings {
        if f.edge_id.is_none() && f.node_id.as_deref() == Some(node.id.as_str()) {
            all_node_findings.push(f);
        }
    }

    let has_truncation = all_node_findings
        .iter()
        .any(|f| f.code.eq_ignore_ascii_case("TEXT_TRUNCATION"));
    let has_oslog = all_node_findings
        .iter()
        .any(|f| f.code.eq_ignore_ascii_case("OSLOG_ERROR"));

    let assert_step = E2eAssertStep {
        no_crashes: true,
        no_error_logs: has_oslog,
        no_truncation: has_truncation,
        ..Default::default()
    };

    let mut manual_codes: BTreeSet<String> = BTreeSet::new();
    let mut variants_needed: BTreeSet<String> = BTreeSet::new();
    for f in &all_node_findings {
        if f.severity.eq_ignore_ascii_case("error") {
            if let Some(ref v) = f.variant {
                variants_needed.insert(v.clone());
            }
            if !matches!(
                f.code.as_str(),
                "APP_CRASH" | "OSLOG_ERROR" | "TEXT_TRUNCATION"
            ) {
                manual_codes.insert(f.code.clone());
            }
        }
    }
    for vc in &node.variant_checks {
        if vc.error.is_some()
            || vc
                .findings
                .iter()
                .any(|f| f.severity.eq_ignore_ascii_case("error"))
        {
            variants_needed.insert(vc.variant.clone());
            if vc.error.is_some() {
                manual_codes.insert(format!("VARIANT_CHECK_ERROR({})", vc.variant));
            }
        }
    }

    let mut notes = Vec::new();
    if !variants_needed.is_empty() {
        let vars: Vec<String> = variants_needed.into_iter().collect();
        notes.push(format!(
            "Variant context: error occurred under variant(s) [{}]; apply traits via `xcloom sim ui` / `xcloom sim unfold` before replaying.",
            vars.join(", ")
        ));
    }
    if !manual_codes.is_empty() {
        let codes: Vec<String> = manual_codes.into_iter().collect();
        notes.push(format!(
            "Verification scope: E2E reproduces navigation + listed assertions; geometry/variant checks [{}] require `xcloom ux explore` or `xcloom matrix`.",
            codes.join(", ")
        ));
    }
    (assert_step, notes)
}

pub(super) fn build_replay_flows(
    graph: &UxExploreGraph,
) -> Result<(Vec<EmittedReplayFlow>, Vec<String>)> {
    let mut warnings = Vec::new();
    if graph.bundle_id.trim().is_empty() {
        warnings.push(
            "skipped E2E replay flow export: ux-graph.json has an empty bundle_id".to_string(),
        );
        return Ok((Vec::new(), warnings));
    }

    let mut nodes_by_id: BTreeMap<&str, &UxStateNode> = BTreeMap::new();
    for n in &graph.nodes {
        nodes_by_id.entry(n.id.as_str()).or_insert(n);
    }
    let mut flows = Vec::new();
    let mut used_filenames: BTreeSet<String> = BTreeSet::new();

    let mut alloc_filename = |base: String| -> String {
        let mut candidate = format!("{base}.yaml");
        let mut idx = 2usize;
        while !used_filenames.insert(candidate.clone()) {
            candidate = format!("{base}-{idx}.yaml");
            idx += 1;
        }
        candidate
    };

    for (edge_idx, edge) in graph.edges.iter().enumerate() {
        if !edge_is_failing(edge) {
            continue;
        }
        if !edge.action.trim().eq_ignore_ascii_case("tap") {
            warnings.push(format!(
                "skipped replay flow for edge '{}': unsupported action '{}' (only tap actions are exported)",
                edge.id, edge.action
            ));
            continue;
        }
        let Some(src) = nodes_by_id.get(edge.from_node.as_str()) else {
            warnings.push(format!(
                "skipped replay flow for edge '{}': source node '{}' not found in graph.nodes (cannot reconstruct path_from_root)",
                edge.id, edge.from_node
            ));
            continue;
        };
        if src.has_non_tap_ancestry {
            warnings.push(format!(
                "skipped replay flow for edge '{}': source node '{}' depends on non-tap interactive session steps (swipe/type/back/relaunch)",
                edge.id, src.id
            ));
            continue;
        }
        let safe_id = sanitize_path_component_id(&edge.id, &format!("e{edge_idx}"));
        let filename = alloc_filename(format!("edge-{safe_id}"));
        let mut steps = Vec::new();
        steps.push(E2eStep::Launch(E2eLaunchStep {
            bundle_id: Some(graph.bundle_id.clone()),
            ..Default::default()
        }));
        for s in &src.path_from_root {
            steps.push(tap_step_from_replay(s));
        }
        steps.push(tap_step_from_edge(edge));
        let (assert_step, extra_notes) = collect_edge_assertions_and_notes(edge);
        steps.push(E2eStep::Assert(assert_step));

        let spec = E2eFlowSpec {
            name: Some(format!("ux-repro-edge-{safe_id}")),
            app: Some(graph.bundle_id.clone()),
            udid: None,
            inspect: false,
            timeout_ms: None,
            steps,
        };
        let reason = if !edge.crashes.is_empty() {
            "crash"
        } else if edge.dead_tap {
            "dead_tap"
        } else {
            edge.status.as_str()
        };
        let mut comments = vec![format!(
            "Auto-generated by xcloom ux report for edge {} (status={}, reason={}, from={} -> to={})",
            edge.id, edge.status, reason, edge.from_node, edge.to_node
        )];
        comments.extend(extra_notes);
        let yaml = render_e2e_replay_yaml(&spec, &comments)?;
        flows.push(EmittedReplayFlow {
            target_key: format!("edge:{}", edge.id),
            rel_path: format!("repro-flows/{filename}"),
            filename,
            yaml,
        });
    }

    for (node_idx, node) in graph.nodes.iter().enumerate() {
        if !node_has_error_findings(node, &graph.findings) {
            continue;
        }
        if node.has_non_tap_ancestry {
            warnings.push(format!(
                "skipped replay flow for node '{}': path_from_root depends on non-tap interactive session steps (swipe/type/back/relaunch)",
                node.id
            ));
            continue;
        }
        let safe_id = sanitize_path_component_id(&node.id, &format!("n{node_idx}"));
        let filename = alloc_filename(format!("node-{safe_id}"));
        let mut steps = Vec::new();
        steps.push(E2eStep::Launch(E2eLaunchStep {
            bundle_id: Some(graph.bundle_id.clone()),
            ..Default::default()
        }));
        for s in &node.path_from_root {
            steps.push(tap_step_from_replay(s));
        }
        let (assert_step, extra_notes) = collect_node_assertions_and_notes(node, &graph.findings);
        steps.push(E2eStep::Assert(assert_step));

        let spec = E2eFlowSpec {
            name: Some(format!("ux-repro-node-{safe_id}")),
            app: Some(graph.bundle_id.clone()),
            udid: None,
            inspect: false,
            timeout_ms: None,
            steps,
        };
        let mut comments = vec![format!(
            "Auto-generated by xcloom ux report for node {} (title={:?}, depth={})",
            node.id, node.title, node.depth
        )];
        comments.extend(extra_notes);
        let yaml = render_e2e_replay_yaml(&spec, &comments)?;
        flows.push(EmittedReplayFlow {
            target_key: format!("node:{}", node.id),
            rel_path: format!("repro-flows/{filename}"),
            filename,
            yaml,
        });
    }

    Ok((flows, warnings))
}
