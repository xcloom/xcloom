//! Declarative YAML schema for `xcloom e2e run <flow.yaml|dir>`.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value as YamlValue;
use std::fs;
use std::path::{Path, PathBuf};

/// Top-level declarative E2E flow specification (`.yaml` / `.yml`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct E2eFlowSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(
        default,
        alias = "app_id",
        alias = "bundle_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub app: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udid: Option<String>,
    #[serde(default)]
    pub inspect: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub steps: Vec<E2eStep>,
}

/// One declarative step inside an XCLoom E2E YAML flow.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum E2eStep {
    Launch(E2eLaunchStep),
    Relaunch(E2eLaunchStep),
    Tap(E2eTapStep),
    Type(E2eTypeStep),
    Swipe(E2eSwipeStep),
    Scroll(E2eScrollStep),
    Await(E2eAwaitStep),
    Assert(E2eAssertStep),
    Button(String),
    Key(String),
    OpenUrl(String),
    Screenshot(E2eScreenshotStep),
    #[serde(alias = "diff-ui")]
    DiffUi(E2eDiffUiStep),
    #[serde(alias = "run-flow")]
    RunFlow(String),
}

impl E2eStep {
    pub fn op_name(&self) -> &'static str {
        match self {
            Self::Launch(_) => "launch",
            Self::Relaunch(_) => "relaunch",
            Self::Tap(_) => "tap",
            Self::Type(_) => "type",
            Self::Swipe(_) => "swipe",
            Self::Scroll(_) => "scroll",
            Self::Await(_) => "await",
            Self::Assert(_) => "assert",
            Self::Button(_) => "button",
            Self::Key(_) => "key",
            Self::OpenUrl(_) => "open_url",
            Self::Screenshot(_) => "screenshot",
            Self::DiffUi(_) => "diff_ui",
            Self::RunFlow(_) => "run_flow",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct E2eLaunchStep {
    #[serde(default, alias = "app_id", skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(default)]
    pub inspect: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inspect_port: Option<u16>,
    #[serde(default)]
    pub clear_state: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settle_ms: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct E2eTapStep {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, rename = "ref", skip_serializing_if = "Option::is_none")]
    pub ref_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub point: Option<[f64; 2]>,
    #[serde(default)]
    pub optional: bool,
    #[serde(default)]
    pub after_snapshot: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settle: Option<String>,
}

impl E2eTapStep {
    /// Resolve the canonical selector string (`@eN`, `id:...`, `label:...`, `text:...`, or `x,y`).
    pub fn resolved_selector(&self) -> Result<String> {
        if let Some([x, y]) = self.point {
            return Ok(format!("{x:.1},{y:.1}"));
        }
        if let Some(ref t) = self.target
            && !t.trim().is_empty()
        {
            return Ok(t.trim().to_string());
        }
        if let Some(ref r) = self.ref_id {
            let trimmed = r.trim();
            if !trimmed.is_empty() {
                return Ok(if trimmed.starts_with('@') {
                    trimmed.to_string()
                } else {
                    format!("@{trimmed}")
                });
            }
        }
        if let Some(ref id) = self.id
            && !id.trim().is_empty()
        {
            return Ok(format!("id:{}", id.trim()));
        }
        if let Some(ref l) = self.label
            && !l.trim().is_empty()
        {
            return Ok(format!("label:{}", l.trim()));
        }
        if let Some(ref txt) = self.text
            && !txt.trim().is_empty()
        {
            return Ok(format!("text:{}", txt.trim()));
        }
        bail!("tap step requires one of `target`, `ref`, `id`, `label`, `text`, or `point`")
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct E2eTypeStep {
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct E2eSwipeStep {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direction: Option<String>,
    #[serde(default = "default_swipe_distance")]
    pub distance: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<[f64; 2]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<[f64; 2]>,
    #[serde(default = "default_swipe_duration_ms")]
    pub duration_ms: u64,
}

fn default_swipe_distance() -> f64 {
    280.0
}

fn default_swipe_duration_ms() -> u64 {
    350
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct E2eScrollStep {
    #[serde(default = "default_scroll_direction")]
    pub direction: String,
    #[serde(default = "default_swipe_distance")]
    pub distance: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until_visible: Option<String>,
    #[serde(default = "default_max_scrolls")]
    pub max_scrolls: usize,
}

fn default_scroll_direction() -> String {
    "up".to_string()
}

fn default_max_scrolls() -> usize {
    8
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct E2eAwaitStep {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visible: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hidden: Option<String>,
    #[serde(default)]
    pub idle: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quiet_ms: Option<u64>,
}

fn deserialize_string_or_vec<'de, D>(deserializer: D) -> std::result::Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StringOrVec {
        One(String),
        Many(Vec<String>),
    }
    match StringOrVec::deserialize(deserializer)? {
        StringOrVec::One(s) => Ok(vec![s]),
        StringOrVec::Many(v) => Ok(v),
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct E2eAssertStep {
    #[serde(
        default,
        deserialize_with = "deserialize_string_or_vec",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub exists: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_string_or_vec",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub not_exists: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visible: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_visible: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_string_or_vec",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub text_contains: Vec<String>,
    #[serde(default)]
    pub no_truncation: bool,
    /// With `no_truncation`: text OCR could not match to its label makes the step not checked.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub strict_coverage: bool,
    #[serde(default)]
    pub no_crashes: bool,
    #[serde(default)]
    pub no_error_logs: bool,
    #[serde(default)]
    pub include_private_views: bool,
}

impl E2eAssertStep {
    fn merge_from(&mut self, other: E2eAssertStep) {
        self.exists.extend(other.exists);
        self.not_exists.extend(other.not_exists);
        if let Some(vis) = other.visible {
            if self.visible.is_none() {
                self.visible = Some(vis);
            } else {
                self.exists.push(vis);
            }
        }
        if let Some(nvis) = other.not_visible {
            if self.not_visible.is_none() {
                self.not_visible = Some(nvis);
            } else {
                self.not_exists.push(nvis);
            }
        }
        self.text_contains.extend(other.text_contains);
        self.no_truncation |= other.no_truncation;
        self.strict_coverage |= other.strict_coverage;
        self.no_crashes |= other.no_crashes;
        self.no_error_logs |= other.no_error_logs;
        self.include_private_views |= other.include_private_views;
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct E2eScreenshotStep {
    #[serde(alias = "out")]
    pub path: PathBuf,
    #[serde(default)]
    pub settle_ms: u64,
    /// Accept a near-uniform (solid colour) frame without accessibility confirmation, for
    /// screens that are intentionally one colour.
    #[serde(default)]
    pub allow_blank: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct E2eDiffUiStep {
    pub baseline: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_out: Option<PathBuf>,
    #[serde(default = "default_diff_tolerance")]
    pub tolerance: u8,
    #[serde(default = "default_diff_max_mismatch")]
    pub max_mismatch_pct: f64,
    /// Accept a near-uniform (solid colour) candidate frame without accessibility confirmation.
    #[serde(default)]
    pub allow_blank: bool,
}

fn default_diff_tolerance() -> u8 {
    4
}

fn default_diff_max_mismatch() -> f64 {
    0.25
}

fn parse_step_value(val: &YamlValue, idx: usize) -> Result<E2eStep> {
    if let Some(s) = val.as_str() {
        return match s.trim() {
            "launch" => Ok(E2eStep::Launch(E2eLaunchStep::default())),
            "relaunch" => Ok(E2eStep::Relaunch(E2eLaunchStep::default())),
            "back" => Ok(E2eStep::Button("back".to_string())),
            "home" => Ok(E2eStep::Button("home".to_string())),
            other => bail!("step #{idx}: unknown shorthand command '{other}'"),
        };
    }

    let Some(map) = val.as_object() else {
        bail!("step #{idx}: expected a YAML mapping or shorthand command string");
    };
    if map.len() != 1 {
        bail!(
            "step #{idx}: each step mapping must have exactly one command key (found {})",
            map.len()
        );
    }
    let (k_val, v) = map.iter().next().unwrap();
    let key = k_val.trim().to_ascii_lowercase();

    match key.as_str() {
        "launch" | "relaunch" => {
            let step = match v {
                YamlValue::Null | YamlValue::Bool(_) => E2eLaunchStep::default(),
                YamlValue::String(s) => E2eLaunchStep {
                    bundle_id: (!s.trim().is_empty()).then(|| s.trim().to_string()),
                    ..Default::default()
                },
                YamlValue::Object(_) => serde_json::from_value(v.clone())
                    .with_context(|| format!("step #{idx}: invalid `{key}` parameters"))?,
                _ => bail!("step #{idx}: `{key}` expects a bundle ID string or mapping"),
            };
            if key == "launch" {
                Ok(E2eStep::Launch(step))
            } else {
                Ok(E2eStep::Relaunch(step))
            }
        }
        "tap" => {
            let step = match v {
                YamlValue::String(s) => E2eTapStep {
                    target: Some(s.clone()),
                    ..Default::default()
                },
                YamlValue::Object(_) => serde_json::from_value(v.clone())
                    .with_context(|| format!("step #{idx}: invalid `tap` parameters"))?,
                _ => bail!("step #{idx}: `tap` expects a selector string or mapping"),
            };
            let _ = step
                .resolved_selector()
                .with_context(|| format!("step #{idx}"))?;
            Ok(E2eStep::Tap(step))
        }
        "type" => {
            let step = match v {
                YamlValue::String(s) => E2eTypeStep {
                    text: s.clone(),
                    target: None,
                },
                YamlValue::Object(_) => serde_json::from_value(v.clone())
                    .with_context(|| format!("step #{idx}: invalid `type` parameters"))?,
                _ => bail!("step #{idx}: `type` expects text string or mapping"),
            };
            Ok(E2eStep::Type(step))
        }
        "swipe" => {
            let step = match v {
                YamlValue::String(s) => E2eSwipeStep {
                    direction: Some(s.clone()),
                    distance: default_swipe_distance(),
                    start: None,
                    end: None,
                    duration_ms: default_swipe_duration_ms(),
                },
                YamlValue::Object(_) => serde_json::from_value(v.clone())
                    .with_context(|| format!("step #{idx}: invalid `swipe` parameters"))?,
                _ => bail!("step #{idx}: `swipe` expects direction string or mapping"),
            };
            Ok(E2eStep::Swipe(step))
        }
        "scroll" => {
            let step = match v {
                YamlValue::Null => E2eScrollStep {
                    direction: default_scroll_direction(),
                    distance: default_swipe_distance(),
                    until_visible: None,
                    max_scrolls: 1,
                },
                YamlValue::String(s) => E2eScrollStep {
                    direction: s.clone(),
                    distance: default_swipe_distance(),
                    until_visible: None,
                    max_scrolls: 1,
                },
                YamlValue::Object(_) => serde_json::from_value(v.clone())
                    .with_context(|| format!("step #{idx}: invalid `scroll` parameters"))?,
                _ => bail!("step #{idx}: `scroll` expects direction string or mapping"),
            };
            Ok(E2eStep::Scroll(step))
        }
        "await" => {
            let step = match v {
                YamlValue::String(s) if s.trim().eq_ignore_ascii_case("idle") => E2eAwaitStep {
                    idle: true,
                    ..Default::default()
                },
                YamlValue::String(s) => E2eAwaitStep {
                    visible: Some(s.clone()),
                    ..Default::default()
                },
                YamlValue::Object(_) => serde_json::from_value(v.clone())
                    .with_context(|| format!("step #{idx}: invalid `await` parameters"))?,
                _ => bail!("step #{idx}: `await` expects selector/idle string or mapping"),
            };
            if step.visible.is_none() && step.hidden.is_none() && !step.idle {
                bail!("step #{idx}: `await` requires `visible`, `hidden`, or `idle: true`");
            }
            Ok(E2eStep::Await(step))
        }
        "assert" => {
            let step = match v {
                YamlValue::String(s) => E2eAssertStep {
                    exists: vec![s.clone()],
                    ..Default::default()
                },
                YamlValue::Object(_) => serde_json::from_value(v.clone())
                    .with_context(|| format!("step #{idx}: invalid `assert` parameters"))?,
                YamlValue::Array(items) => {
                    if items.is_empty() {
                        bail!("step #{idx}: `assert` list must not be empty");
                    }
                    let mut combined = E2eAssertStep::default();
                    for (item_i, item) in items.iter().enumerate() {
                        let parsed = match item {
                            YamlValue::String(s) => E2eAssertStep {
                                exists: vec![s.clone()],
                                ..Default::default()
                            },
                            YamlValue::Object(_) => serde_json::from_value(item.clone())
                                .with_context(|| {
                                    format!(
                                        "step #{idx}: invalid `assert` item #{}",
                                        item_i + 1
                                    )
                                })?,
                            _ => bail!(
                                "step #{idx}: `assert` item #{} expects a selector string or mapping",
                                item_i + 1
                            ),
                        };
                        combined.merge_from(parsed);
                    }
                    combined
                }
                _ => bail!(
                    "step #{idx}: `assert` expects a selector string, mapping, or list of assertions"
                ),
            };
            Ok(E2eStep::Assert(step))
        }
        "button" => {
            let b = v
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("step #{idx}: `button` expects a string"))?;
            Ok(E2eStep::Button(b.trim().to_string()))
        }
        "key" => {
            let k = v
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("step #{idx}: `key` expects a string"))?;
            Ok(E2eStep::Key(k.trim().to_string()))
        }
        "open_url" | "open-url" => {
            let u = v
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("step #{idx}: `open_url` expects a URL string"))?;
            Ok(E2eStep::OpenUrl(u.trim().to_string()))
        }
        "screenshot" => {
            let step = match v {
                YamlValue::String(s) => E2eScreenshotStep {
                    path: PathBuf::from(s.trim()),
                    settle_ms: 0,
                    allow_blank: false,
                },
                YamlValue::Object(_) => serde_json::from_value(v.clone())
                    .with_context(|| format!("step #{idx}: invalid `screenshot` parameters"))?,
                _ => bail!("step #{idx}: `screenshot` expects a file path string or mapping"),
            };
            Ok(E2eStep::Screenshot(step))
        }
        "diff_ui" | "diff-ui" => {
            let step = match v {
                YamlValue::String(s) => E2eDiffUiStep {
                    baseline: PathBuf::from(s.trim()),
                    diff_out: None,
                    tolerance: default_diff_tolerance(),
                    max_mismatch_pct: default_diff_max_mismatch(),
                    allow_blank: false,
                },
                YamlValue::Object(_) => serde_json::from_value(v.clone())
                    .with_context(|| format!("step #{idx}: invalid `diff_ui` parameters"))?,
                _ => bail!("step #{idx}: `diff_ui` expects baseline path or mapping"),
            };
            Ok(E2eStep::DiffUi(step))
        }
        "run_flow" | "run-flow" => {
            let p = v
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("step #{idx}: `run_flow` expects a file path"))?;
            Ok(E2eStep::RunFlow(p.trim().to_string()))
        }
        other => bail!("step #{idx}: unrecognized E2E step '{other}'"),
    }
}

/// Parse an XCLoom declarative E2E YAML document into [`E2eFlowSpec`].
pub fn parse_e2e_flow_yaml(yaml: &str, source_path: Option<&Path>) -> Result<E2eFlowSpec> {
    let raw: YamlValue = xcloom_core::yaml::from_yaml_str(yaml).with_context(|| {
        format!(
            "parsing E2E YAML{}",
            source_path
                .map(|p| format!(" {}", p.display()))
                .unwrap_or_default()
        )
    })?;
    let Some(map) = raw.as_object() else {
        bail!("E2E flow YAML root must be a mapping with `steps:`");
    };

    const ALLOWED_TOP_KEYS: &[&str] = &[
        "name",
        "app",
        "app_id",
        "bundle_id",
        "udid",
        "inspect",
        "timeout_ms",
        "steps",
    ];
    for key_str in map.keys() {
        if !ALLOWED_TOP_KEYS.contains(&key_str.as_str()) {
            bail!(
                "unknown top-level E2E flow field '{key_str}' (expected one of: {})",
                ALLOWED_TOP_KEYS.join(", ")
            );
        }
    }

    let str_field = |keys: &[&str]| -> Result<Option<String>> {
        for k in keys {
            if let Some(val) = map.get(*k) {
                if val.is_null() {
                    continue;
                }
                let Some(s) = val.as_str() else {
                    bail!("E2E flow YAML field `{k}` must be a string");
                };
                let t = s.trim();
                if !t.is_empty() {
                    return Ok(Some(t.to_string()));
                }
            }
        }
        Ok(None)
    };

    let name = str_field(&["name"])?.or_else(|| {
        source_path
            .and_then(|p| p.file_stem())
            .and_then(|s| s.to_str())
            .map(String::from)
    });
    let app = str_field(&["app", "app_id", "bundle_id"])?;
    let udid = str_field(&["udid"])?;
    let inspect = match map.get("inspect") {
        None | Some(YamlValue::Null) => false,
        Some(v) => v
            .as_bool()
            .ok_or_else(|| anyhow::anyhow!("E2E flow YAML field `inspect` must be a boolean"))?,
    };
    let timeout_ms = match map.get("timeout_ms") {
        None | Some(YamlValue::Null) => None,
        Some(v) => Some(v.as_u64().ok_or_else(|| {
            anyhow::anyhow!("E2E flow YAML field `timeout_ms` must be a non-negative integer")
        })?),
    };

    let steps_val = map
        .get("steps")
        .ok_or_else(|| anyhow::anyhow!("E2E flow YAML is missing required `steps:` list"))?;
    let Some(seq) = steps_val.as_array() else {
        bail!("E2E flow YAML `steps` must be a YAML sequence");
    };
    let mut steps = Vec::with_capacity(seq.len());
    for (idx, item) in seq.iter().enumerate() {
        steps.push(parse_step_value(item, idx)?);
    }

    Ok(E2eFlowSpec {
        name,
        app,
        udid,
        inspect,
        timeout_ms,
        steps,
    })
}

/// Load a single E2E flow YAML file from disk.
pub fn load_e2e_flow_file(path: &Path) -> Result<E2eFlowSpec> {
    let raw =
        fs::read_to_string(path).with_context(|| format!("reading E2E flow {}", path.display()))?;
    parse_e2e_flow_yaml(&raw, Some(path))
}

/// Resolve a file or directory into a deterministically sorted list of `.yaml`/`.yml` flow files.
pub fn discover_e2e_flow_files(path: &Path) -> Result<Vec<PathBuf>> {
    if path.is_file() {
        return Ok(vec![path.to_path_buf()]);
    }
    if !path.is_dir() {
        bail!("E2E flow path not found: {}", path.display());
    }
    let mut found = Vec::new();
    collect_yaml_files(path, &mut found)?;
    found.sort();
    if found.is_empty() {
        bail!(
            "no .yaml or .yml E2E flow files found in {}",
            path.display()
        );
    }
    Ok(found)
}

fn collect_yaml_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .with_context(|| format!("reading directory {}", dir.display()))?
        .flatten()
        .map(|e| e.path())
        .collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            let hidden = p
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.starts_with('.'));
            if !hidden {
                collect_yaml_files(&p, out)?;
            }
        } else if p.is_file() {
            let ext = p
                .extension()
                .and_then(|s| s.to_str())
                .map(|s| s.to_ascii_lowercase());
            if matches!(ext.as_deref(), Some("yaml" | "yml")) {
                out.push(p);
            }
        }
    }
    Ok(())
}
