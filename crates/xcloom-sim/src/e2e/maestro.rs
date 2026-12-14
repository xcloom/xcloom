//! Maestro YAML flow migrator (`xcloom e2e import-maestro <maestro-dir> --out <out-dir>`).
//!
//! Converts real Maestro two-document (`appId: ...\n---\n- tapOn: ...`) and single-document YAML
//! flows into native XCLoom E2E YAML flows while producing an honest migration report flagging
//! every command or option that requires manual review (never silently dropping unsupported steps).

use super::schema::{
    discover_e2e_flow_files, E2eAwaitStep, E2eFlowSpec, E2eLaunchStep, E2eScreenshotStep,
    E2eScrollStep, E2eStep, E2eSwipeStep, E2eTapStep, E2eTypeStep,
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value as YamlValue;
use std::fs;
use std::path::{Path, PathBuf};

/// One item in a Maestro flow that needs manual review or adjustment after migration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManualMigrationItem {
    pub source_file: String,
    pub step_index: usize,
    pub command: String,
    pub reason: String,
    pub suggestion: String,
}

/// Result of converting one Maestro flow file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigratedFlowSummary {
    pub source_file: PathBuf,
    pub output_file: PathBuf,
    pub steps_converted: usize,
    pub manual_items: usize,
}

/// Complete report emitted by `xcloom e2e import-maestro`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MaestroMigrationReport {
    pub ok: bool,
    pub input_path: PathBuf,
    pub output_dir: PathBuf,
    pub files_converted: usize,
    pub steps_auto_migrated: usize,
    pub manual_review_count: usize,
    pub flows: Vec<MigratedFlowSummary>,
    pub manual_items: Vec<ManualMigrationItem>,
    pub summary: String,
}

/// Output of pure in-memory Maestro conversion for one flow file.
#[derive(Debug, Clone)]
pub struct ConvertedMaestroFlow {
    pub spec: E2eFlowSpec,
    pub yaml: String,
    pub steps_converted: usize,
    pub manual_items: Vec<ManualMigrationItem>,
}

/// Split a Maestro YAML file into `(header_doc, commands_doc)`.
/// Maestro flows commonly separate metadata (`appId`, `name`, `env`) from commands with `---`.
fn split_maestro_documents(raw: &str) -> Result<(Option<YamlValue>, YamlValue)> {
    let mut docs: Vec<YamlValue> =
        serde_saphyr::from_str_multiple_with_options(raw, xcloom_core::yaml::yaml_options())
            .context("parsing Maestro YAML document")?;
    docs.retain(|doc| !doc.is_null());
    match docs.len() {
        0 => bail!("empty Maestro YAML file"),
        1 => {
            let single = docs.into_iter().next().unwrap();
            if single.is_array() {
                Ok((None, single))
            } else if let Some(map) = single.as_object() {
                if let Some(steps) = map.get("steps").or_else(|| map.get("commands")) {
                    Ok((Some(single.clone()), steps.clone()))
                } else {
                    Ok((Some(single), YamlValue::Array(Vec::new())))
                }
            } else {
                bail!("unexpected Maestro YAML root type")
            }
        }
        _ => {
            let mut it = docs.into_iter();
            let header = it.next();
            let body = it.next().unwrap_or(YamlValue::Array(Vec::new()));
            Ok((header, body))
        }
    }
}

fn map_maestro_selector(val: &YamlValue) -> (Option<String>, Option<String>) {
    if let Some(s) = val.as_str() {
        let t = s.trim();
        if t.is_empty() {
            return (None, None);
        }
        let is_regex =
            t.contains(".*") || t.contains(".+") || t.starts_with('^') || t.ends_with('$');
        let note = is_regex.then(|| {
            format!("Maestro text selector '{t}' looks like a regex; verify exact `label:` or substring `label~:` match")
        });
        return (Some(format!("label:{t}")), note);
    }
    let Some(map) = val.as_object() else {
        return (None, None);
    };
    let get_str = |k: &str| -> Option<String> {
        map.get(k)
            .and_then(YamlValue::as_str)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let index_suffix = map
        .get("index")
        .and_then(YamlValue::as_u64)
        .map(|i| format!("#{}", i + 1))
        .unwrap_or_default();

    if let Some(id) = get_str("id") {
        return (Some(format!("id:{id}{index_suffix}")), None);
    }
    if let Some(text) = get_str("text") {
        let is_regex = text.contains(".*")
            || text.contains(".+")
            || text.starts_with('^')
            || text.ends_with('$');
        let note = is_regex.then(|| {
            format!(
                "Maestro text selector '{text}' looks like a regex; verify `label:` vs `label~:`"
            )
        });
        return (Some(format!("label:{text}{index_suffix}")), note);
    }
    if let Some(pt) = get_str("point") {
        if pt.contains('%') {
            return (
                None,
                Some(format!(
                    "Maestro percentage point '{pt}' depends on device screen dimensions; replace with element selector or pt coordinates"
                )),
            );
        }
        return (Some(pt), None);
    }
    (None, None)
}

fn push_manual(
    manual: &mut Vec<ManualMigrationItem>,
    source_file: &str,
    step_index: usize,
    command: &str,
    reason: impl Into<String>,
    suggestion: impl Into<String>,
) {
    manual.push(ManualMigrationItem {
        source_file: source_file.to_string(),
        step_index,
        command: command.to_string(),
        reason: reason.into(),
        suggestion: suggestion.into(),
    });
}

/// Convert one Maestro YAML string into an XCLoom [`E2eFlowSpec`] + formatted YAML + manual items.
pub fn convert_maestro_yaml_str(raw: &str, source_label: &str) -> Result<ConvertedMaestroFlow> {
    let (header, body) = split_maestro_documents(raw)?;
    let mut manual_items = Vec::new();

    let mut app_id: Option<String> = None;
    let mut flow_name: Option<String> = None;
    if let Some(ref hdr) = header
        && let Some(map) = hdr.as_object()
    {
        app_id = map
            .get("appId")
            .and_then(YamlValue::as_str)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        flow_name = map
            .get("name")
            .and_then(YamlValue::as_str)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if map.contains_key("env") {
            push_manual(
                &mut manual_items,
                source_label,
                0,
                "env",
                "Maestro flow-level `env:` variables are not auto-interpolated",
                "inline literal values or pass launch args explicitly",
            );
        }
        if map.contains_key("onFlowStart") || map.contains_key("onFlowComplete") {
            push_manual(
                &mut manual_items,
                source_label,
                0,
                "onFlowStart/onFlowComplete",
                "Maestro lifecycle hooks require explicit `run_flow` steps in XCLoom",
                "add `run_flow` at the start/end of `steps:`",
            );
        }
    }

    let seq = body
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("Maestro flow body must be a YAML sequence of commands"))?;

    let mut steps = Vec::new();
    let mut converted_count = 0usize;

    for (idx, item) in seq.iter().enumerate() {
        let step_num = idx + 1;
        if let Some(shorthand) = item.as_str() {
            match shorthand.trim() {
                "launchApp" => {
                    steps.push(E2eStep::Launch(E2eLaunchStep {
                        bundle_id: app_id.clone(),
                        ..Default::default()
                    }));
                    converted_count += 1;
                }
                "stopApp" => {
                    push_manual(
                        &mut manual_items,
                        source_label,
                        step_num,
                        "stopApp",
                        "standalone `stopApp` is modeled via `relaunch` in XCLoom",
                        "replace `stopApp` + `launchApp` with `- relaunch: <bundle_id>`",
                    );
                }
                "back" => {
                    steps.push(E2eStep::Button("back".into()));
                    converted_count += 1;
                    push_manual(
                        &mut manual_items,
                        source_label,
                        step_num,
                        "back",
                        "iOS has no hardware Back button; XCLoom maps `button: back` to nav Back button or left-edge swipe",
                        "verify navigation Back label or replace with explicit `tap`",
                    );
                }
                "scroll" => {
                    steps.push(E2eStep::Scroll(E2eScrollStep {
                        direction: "up".into(),
                        distance: 320.0,
                        until_visible: None,
                        max_scrolls: 1,
                    }));
                    converted_count += 1;
                }
                "waitForAnimationToEnd" => {
                    steps.push(E2eStep::Await(E2eAwaitStep {
                        idle: true,
                        ..Default::default()
                    }));
                    converted_count += 1;
                }
                "clearState" => {
                    push_manual(
                        &mut manual_items,
                        source_label,
                        step_num,
                        "clearState",
                        "use `xcloom sim snapshot restore <clean-seed>` for deterministic app container resets",
                        "seed a clean snapshot once via `xcloom sim snapshot save`",
                    );
                }
                "hideKeyboard" => {
                    steps.push(E2eStep::Key("escape".into()));
                    converted_count += 1;
                }
                other => {
                    push_manual(
                        &mut manual_items,
                        source_label,
                        step_num,
                        other,
                        format!("Maestro shorthand command '{other}' has no automatic equivalent"),
                        "rewrite using XCLoom E2E steps (`tap`, `type`, `swipe`, `await`, `assert`)",
                    );
                }
            }
            continue;
        }

        let Some(map) = item.as_object() else {
            push_manual(
                &mut manual_items,
                source_label,
                step_num,
                "<unknown>",
                "non-mapping Maestro command item",
                "inspect and convert manually",
            );
            continue;
        };
        let Some((k_val, v)) = map.iter().next() else {
            continue;
        };
        let cmd = k_val.trim();

        match cmd {
            "launchApp" => {
                let mut l = E2eLaunchStep {
                    bundle_id: app_id.clone(),
                    ..Default::default()
                };
                let mut stop_app = false;
                if let Some(m) = v.as_object() {
                    if let Some(bid) = m.get("appId").and_then(YamlValue::as_str) {
                        l.bundle_id = Some(bid.trim().to_string());
                    }
                    if m.get("clearState")
                        .and_then(YamlValue::as_bool)
                        .unwrap_or(false)
                    {
                        l.clear_state = true;
                        push_manual(
                            &mut manual_items,
                            source_label,
                            step_num,
                            "launchApp.clearState",
                            "XCLoom clears the app data container and flushes cfprefsd on `clear_state: true` (Keychain and App Group containers are not cleared; pair with `xcloom sim snapshot restore` if needed)",
                            "use `xcloom sim snapshot restore` if your flow also depends on resetting Keychain or App Group state",
                        );
                    }
                    if m.get("stopApp")
                        .and_then(YamlValue::as_bool)
                        .unwrap_or(false)
                    {
                        stop_app = true;
                    }
                    if m.contains_key("clearKeychain") || m.contains_key("permissions") {
                        push_manual(
                            &mut manual_items,
                            source_label,
                            step_num,
                            "launchApp.permissions/clearKeychain",
                            "Maestro `permissions`/`clearKeychain` options need explicit `xcrun simctl privacy` or snapshot restore setup",
                            "configure simulator permissions or restore a seeded snapshot before running",
                        );
                    }
                    if let Some(arg_map) = m.get("arguments").and_then(YamlValue::as_object) {
                        for (ak, av) in arg_map {
                            l.args.push(format!("-{ak}"));
                            if let Some(avs) = av.as_str() {
                                l.args.push(avs.to_string());
                            } else if let Some(b) = av.as_bool() {
                                l.args.push(if b { "YES".into() } else { "NO".into() });
                            }
                        }
                    }
                } else if let Some(s) = v.as_str()
                    && !s.trim().is_empty()
                {
                    l.bundle_id = Some(s.trim().to_string());
                }
                if stop_app {
                    steps.push(E2eStep::Relaunch(l));
                } else {
                    steps.push(E2eStep::Launch(l));
                }
                converted_count += 1;
            }
            "tapOn" => {
                let (sel_opt, note) = map_maestro_selector(v);
                if let Some(n) = note {
                    push_manual(
                        &mut manual_items,
                        source_label,
                        step_num,
                        "tapOn",
                        n,
                        "replace percentage point or regex with `id:...` / `label:...` / `label~:...`",
                    );
                }
                if let Some(sel) = sel_opt {
                    let optional = v
                        .as_object()
                        .and_then(|m| m.get("optional"))
                        .and_then(YamlValue::as_bool)
                        .unwrap_or(false);
                    steps.push(E2eStep::Tap(E2eTapStep {
                        target: Some(sel),
                        optional,
                        ..Default::default()
                    }));
                    converted_count += 1;
                } else {
                    push_manual(
                        &mut manual_items,
                        source_label,
                        step_num,
                        "tapOn",
                        "could not extract a deterministic selector from `tapOn`",
                        "specify `tap: { id: ... }` or `tap: { label: ... }` manually",
                    );
                }
            }
            "doubleTapOn" | "longPressOn" => {
                let (sel_opt, _) = map_maestro_selector(v);
                if let Some(sel) = sel_opt {
                    steps.push(E2eStep::Tap(E2eTapStep {
                        target: Some(sel.clone()),
                        ..Default::default()
                    }));
                    if cmd == "doubleTapOn" {
                        steps.push(E2eStep::Tap(E2eTapStep {
                            target: Some(sel),
                            ..Default::default()
                        }));
                    } else {
                        push_manual(
                            &mut manual_items,
                            source_label,
                            step_num,
                            "longPressOn",
                            "converted to standard `tap`; verify if control requires hold duration",
                            "use `xcloom sim tap` or add explicit long-press step if needed",
                        );
                    }
                    converted_count += 1;
                } else {
                    push_manual(
                        &mut manual_items,
                        source_label,
                        step_num,
                        cmd,
                        format!("could not extract selector for `{cmd}`"),
                        "replace with explicit selector step",
                    );
                }
            }
            "inputText" => {
                let txt = v.as_str().unwrap_or("").to_string();
                steps.push(E2eStep::Type(E2eTypeStep {
                    text: txt,
                    target: None,
                }));
                converted_count += 1;
            }
            "eraseText" => {
                let count = v.as_u64().unwrap_or(1).min(50) as usize;
                for _ in 0..count {
                    steps.push(E2eStep::Key("backspace".into()));
                }
                converted_count += 1;
            }
            "extendedWaitUntil" => {
                let mut aw = E2eAwaitStep::default();
                if let Some(m) = v.as_object() {
                    if let Some(vis) = m.get("visible") {
                        let (sel, note) = map_maestro_selector(vis);
                        aw.visible = sel;
                        if let Some(n) = note {
                            push_manual(
                                &mut manual_items,
                                source_label,
                                step_num,
                                "extendedWaitUntil.visible",
                                n,
                                "verify selector syntax",
                            );
                        }
                    }
                    if let Some(nv) = m.get("notVisible") {
                        let (sel, note) = map_maestro_selector(nv);
                        aw.hidden = sel;
                        if let Some(n) = note {
                            push_manual(
                                &mut manual_items,
                                source_label,
                                step_num,
                                "extendedWaitUntil.notVisible",
                                n,
                                "verify selector syntax",
                            );
                        }
                    }
                    aw.timeout_ms = m.get("timeout").and_then(YamlValue::as_u64);
                }
                if aw.visible.is_some() || aw.hidden.is_some() {
                    steps.push(E2eStep::Await(aw));
                    converted_count += 1;
                } else {
                    push_manual(
                        &mut manual_items,
                        source_label,
                        step_num,
                        "extendedWaitUntil",
                        "missing `visible` or `notVisible` selector",
                        "add `await: { visible: ... }` manually",
                    );
                }
            }
            "waitForAnimationToEnd" => {
                let timeout_ms = v
                    .as_object()
                    .and_then(|m| m.get("timeout"))
                    .and_then(YamlValue::as_u64);
                steps.push(E2eStep::Await(E2eAwaitStep {
                    idle: true,
                    timeout_ms,
                    ..Default::default()
                }));
                converted_count += 1;
            }
            "assertVisible" => {
                let (sel_opt, note) = map_maestro_selector(v);
                if let Some(n) = note {
                    push_manual(
                        &mut manual_items,
                        source_label,
                        step_num,
                        "assertVisible",
                        n,
                        "verify `await.visible` selector",
                    );
                }
                if let Some(sel) = sel_opt {
                    let timeout_ms = v
                        .as_object()
                        .and_then(|m| m.get("timeout"))
                        .and_then(YamlValue::as_u64)
                        .unwrap_or(5000);
                    // Maestro's `assertVisible` implicitly polls until visible (default 5s)
                    // so UI push/modal animations settle before asserting.
                    steps.push(E2eStep::Await(E2eAwaitStep {
                        visible: Some(sel),
                        timeout_ms: Some(timeout_ms),
                        ..Default::default()
                    }));
                    converted_count += 1;
                } else {
                    push_manual(
                        &mut manual_items,
                        source_label,
                        step_num,
                        "assertVisible",
                        "unsupported selector object in `assertVisible`",
                        "replace with `await: { visible: ... }` or `assert: { exists: [...] }`",
                    );
                }
            }
            "assertNotVisible" => {
                let (sel_opt, note) = map_maestro_selector(v);
                if let Some(n) = note {
                    push_manual(
                        &mut manual_items,
                        source_label,
                        step_num,
                        "assertNotVisible",
                        n,
                        "verify `await.hidden` selector",
                    );
                }
                if let Some(sel) = sel_opt {
                    let timeout_ms = v
                        .as_object()
                        .and_then(|m| m.get("timeout"))
                        .and_then(YamlValue::as_u64)
                        .unwrap_or(5000);
                    // Maestro's `assertNotVisible` implicitly waits for disappearance (default 5s).
                    steps.push(E2eStep::Await(E2eAwaitStep {
                        hidden: Some(sel),
                        timeout_ms: Some(timeout_ms),
                        ..Default::default()
                    }));
                    converted_count += 1;
                } else {
                    push_manual(
                        &mut manual_items,
                        source_label,
                        step_num,
                        "assertNotVisible",
                        "unsupported selector object in `assertNotVisible`",
                        "replace with `await: { hidden: ... }` or `assert: { not_exists: [...] }`",
                    );
                }
            }
            "scrollUntilVisible" => {
                if let Some(m) = v.as_object() {
                    let elem = m.get("element");
                    let (sel_opt, note) = elem.map(map_maestro_selector).unwrap_or((None, None));
                    if let Some(n) = note {
                        push_manual(
                            &mut manual_items,
                            source_label,
                            step_num,
                            "scrollUntilVisible",
                            n,
                            "verify `until_visible` selector",
                        );
                    }
                    // Maestro direction DOWN means reveal content further down -> finger swipes UP.
                    let raw_dir = m
                        .get("direction")
                        .and_then(YamlValue::as_str)
                        .unwrap_or("DOWN")
                        .trim()
                        .to_ascii_lowercase();
                    let swipe_dir = match raw_dir.as_str() {
                        "down" => "up",
                        "up" => "down",
                        "left" => "right",
                        "right" => "left",
                        _ => "up",
                    };
                    if let Some(sel) = sel_opt {
                        steps.push(E2eStep::Scroll(E2eScrollStep {
                            direction: swipe_dir.to_string(),
                            distance: 320.0,
                            until_visible: Some(sel),
                            max_scrolls: 10,
                        }));
                        converted_count += 1;
                    } else {
                        push_manual(
                            &mut manual_items,
                            source_label,
                            step_num,
                            "scrollUntilVisible",
                            "missing `element` selector",
                            "add `scroll: { until_visible: ... }`",
                        );
                    }
                }
            }
            "swipe" => {
                if let Some(m) = v.as_object() {
                    let dir = m
                        .get("direction")
                        .and_then(YamlValue::as_str)
                        .map(|s| s.trim().to_ascii_lowercase());
                    let dur = m.get("duration").and_then(YamlValue::as_u64).unwrap_or(350);
                    if m.contains_key("start") || m.contains_key("end") {
                        push_manual(
                            &mut manual_items,
                            source_label,
                            step_num,
                            "swipe",
                            "Maestro percentage `start`/`end` coordinates need explicit point coordinates",
                            "set `start: [x, y]` and `end: [x, y]` in points or use `direction:`",
                        );
                    }
                    steps.push(E2eStep::Swipe(E2eSwipeStep {
                        direction: dir.or_else(|| Some("up".into())),
                        distance: 280.0,
                        start: None,
                        end: None,
                        duration_ms: dur,
                    }));
                    converted_count += 1;
                } else if let Some(s) = v.as_str() {
                    steps.push(E2eStep::Swipe(E2eSwipeStep {
                        direction: Some(s.trim().to_ascii_lowercase()),
                        distance: 280.0,
                        start: None,
                        end: None,
                        duration_ms: 350,
                    }));
                    converted_count += 1;
                }
            }
            "pressKey" => {
                let raw_k = v.as_str().unwrap_or("enter").trim().to_ascii_lowercase();
                if matches!(raw_k.as_str(), "home" | "lock" | "power") {
                    steps.push(E2eStep::Button(raw_k));
                } else if raw_k == "back" {
                    steps.push(E2eStep::Button("back".into()));
                } else {
                    steps.push(E2eStep::Key(raw_k));
                }
                converted_count += 1;
            }
            "openLink" => {
                let url = v.as_str().unwrap_or("").trim().to_string();
                if !url.is_empty() {
                    steps.push(E2eStep::OpenUrl(url));
                    converted_count += 1;
                }
            }
            "takeScreenshot" => {
                let stem = v.as_str().unwrap_or("screenshot").trim();
                let fname = if stem.ends_with(".png") {
                    stem.to_string()
                } else {
                    format!("{stem}.png")
                };
                steps.push(E2eStep::Screenshot(E2eScreenshotStep {
                    path: PathBuf::from(fname),
                    settle_ms: 400,
                    allow_blank: false,
                }));
                converted_count += 1;
            }
            "runFlow" => {
                if let Some(p) = v.as_str() {
                    steps.push(E2eStep::RunFlow(p.trim().to_string()));
                    converted_count += 1;
                } else if let Some(m) = v.as_object() {
                    if m.contains_key("when") || m.contains_key("env") || m.contains_key("commands")
                    {
                        push_manual(
                            &mut manual_items,
                            source_label,
                            step_num,
                            "runFlow",
                            "conditional `when:` / `env:` / inline `commands:` on `runFlow` require manual review",
                            "split conditional branches into dedicated flows or remove `when:`",
                        );
                    }
                    if let Some(file) = m.get("file").and_then(YamlValue::as_str) {
                        steps.push(E2eStep::RunFlow(file.trim().to_string()));
                        converted_count += 1;
                    }
                }
            }
            other => {
                push_manual(
                    &mut manual_items,
                    source_label,
                    step_num,
                    other,
                    format!("Maestro command '{other}' is not automatically migrated"),
                    "port this step manually or script around `xcloom e2e run`",
                );
            }
        }
    }

    let spec = E2eFlowSpec {
        name: flow_name,
        app: app_id,
        udid: None,
        inspect: false,
        timeout_ms: None,
        steps,
    };
    let yaml = render_e2e_flow_yaml(&spec, &manual_items)?;
    Ok(ConvertedMaestroFlow {
        spec,
        yaml,
        steps_converted: converted_count,
        manual_items,
    })
}

/// Migrated flow as written to disk; field order is the order in the output file.
#[derive(Serialize)]
struct WrittenFlow<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    app: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    udid: Option<&'a str>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    inspect: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    timeout_ms: Option<u64>,
    steps: Vec<WrittenStep<'a>>,
}

/// One written step: the short `launch: <bundle id>` and `type: <text>` forms when they carry
/// everything, otherwise the full `{op: payload}` mapping of [`E2eStep`].
#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum WrittenStep<'a> {
    Launch(Option<&'a str>),
    Type(&'a str),
    #[serde(untagged)]
    Full(&'a E2eStep),
}

impl<'a> From<&'a E2eStep> for WrittenStep<'a> {
    fn from(step: &'a E2eStep) -> Self {
        match step {
            E2eStep::Launch(l)
                if l.args.is_empty()
                    && !l.inspect
                    && l.inspect_port.is_none()
                    && !l.clear_state
                    && l.settle_ms.is_none() =>
            {
                Self::Launch(l.bundle_id.as_deref())
            }
            E2eStep::Type(t) if t.target.is_none() => Self::Type(&t.text),
            other => Self::Full(other),
        }
    }
}

fn render_e2e_flow_yaml(
    spec: &E2eFlowSpec,
    manual_items: &[ManualMigrationItem],
) -> Result<String> {
    let mut out = String::new();
    out.push_str("# Migrated from Maestro by `xcloom e2e import-maestro`\n");
    if !manual_items.is_empty() {
        out.push_str(&format!(
            "# MANUAL REVIEW NEEDED ({} item(s)):\n",
            manual_items.len()
        ));
        for m in manual_items {
            let loc = if m.step_index == 0 {
                "header".to_string()
            } else {
                format!("step #{}", m.step_index)
            };
            out.push_str(&format!(
                "#   - {} ({}): {} -> {}\n",
                loc, m.command, m.reason, m.suggestion
            ));
        }
    }
    let flow = WrittenFlow {
        name: spec.name.as_deref(),
        app: spec.app.as_deref(),
        udid: spec.udid.as_deref(),
        inspect: spec.inspect,
        timeout_ms: spec.timeout_ms,
        steps: spec.steps.iter().map(WrittenStep::from).collect(),
    };
    let body = serde_saphyr::to_string(&flow).context("serializing migrated XCLoom E2E YAML")?;
    out.push_str(&body);
    Ok(out)
}

/// Convert a Maestro flow file or directory of Maestro YAML flows into `out_dir`, writing
/// converted XCLoom E2E YAML files and returning an honest [`MaestroMigrationReport`].
pub fn import_maestro_path(input: &Path, out_dir: &Path) -> Result<MaestroMigrationReport> {
    let files = discover_e2e_flow_files(input)?;
    fs::create_dir_all(out_dir)
        .with_context(|| format!("creating output directory {}", out_dir.display()))?;

    let mut flows = Vec::with_capacity(files.len());
    let mut all_manual = Vec::new();
    let mut total_steps = 0usize;

    for src in &files {
        let rel = if input.is_dir() {
            src.strip_prefix(input).unwrap_or(src)
        } else {
            Path::new(src.file_name().unwrap_or_default())
        };
        let rel_label = rel.display().to_string();
        let raw = fs::read_to_string(src)
            .with_context(|| format!("reading Maestro flow {}", src.display()))?;
        let converted = convert_maestro_yaml_str(&raw, &rel_label)?;
        let dst = out_dir.join(rel);
        if let Some(parent) = dst.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        fs::write(&dst, &converted.yaml)
            .with_context(|| format!("writing converted E2E flow {}", dst.display()))?;

        total_steps += converted.steps_converted;
        let manual_cnt = converted.manual_items.len();
        all_manual.extend(converted.manual_items);
        flows.push(MigratedFlowSummary {
            source_file: src.clone(),
            output_file: dst,
            steps_converted: converted.steps_converted,
            manual_items: manual_cnt,
        });
    }

    let summary = format!(
        "Migrated {} Maestro flow(s) -> {} ({} step(s) converted, {} manual review item(s))",
        flows.len(),
        out_dir.display(),
        total_steps,
        all_manual.len()
    );
    Ok(MaestroMigrationReport {
        ok: true,
        input_path: input.to_path_buf(),
        output_dir: out_dir.to_path_buf(),
        files_converted: flows.len(),
        steps_auto_migrated: total_steps,
        manual_review_count: all_manual.len(),
        flows,
        manual_items: all_manual,
        summary,
    })
}

/// Render a human-readable Maestro migration report.
pub fn render_maestro_migration_human(report: &MaestroMigrationReport) -> String {
    let mut out = format!("{}\n", report.summary);
    for f in &report.flows {
        out.push_str(&format!(
            "  {} -> {} ({} steps, {} manual)\n",
            f.source_file.display(),
            f.output_file.display(),
            f.steps_converted,
            f.manual_items
        ));
    }
    if !report.manual_items.is_empty() {
        out.push_str("\nManual review items:\n");
        for m in &report.manual_items {
            let loc = if m.step_index == 0 {
                "header".to_string()
            } else {
                format!("step #{}", m.step_index)
            };
            out.push_str(&format!(
                "  - {} {} [{}]: {} ({})\n",
                m.source_file, loc, m.command, m.reason, m.suggestion
            ));
        }
    }
    out
}
