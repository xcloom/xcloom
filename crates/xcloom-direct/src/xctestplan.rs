//! Native Apple `.xctestplan` JSON parser, unified scheme test-config resolver, safe target
//! build-variable macro expander, pure-Rust `.xctestconfiguration` v2 binary plist writer, and
//! hosted iOS Simulator test status classifier.

use crate::unsupported::UnsupportedInput;
use crate::xcscheme::ParsedXcscheme;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::fs_safe::read_bounded_regular_bytes;

#[path = "xctestplan_exec.rs"]
mod exec;
pub(crate) use exec::escape_swift_testing_regex_segment;
pub use exec::{
    classify_hosted_launch_outcome, console_indicates_crash_or_launch_failure,
    expand_safe_build_macros, expand_scheme_test_args_env,
    format_swift_testing_exact_selection_regex, looks_like_xctest_relative_id,
    normalize_target_relative_test_id, partition_selection_ids_for_bundle, read_hosted_test_status,
    resolve_scheme_test_execution_for_project, validate_testplan_targets_against_project,
    write_xctest_configuration_file, HostedLaunchOutcome, HostedTestStatus,
    ResolvedProjectTestExecution,
};
#[path = "xctestplan_runner.rs"]
mod runner;
#[cfg(test)]
pub(crate) use runner::stage_bundle_storekit_if_needed;
pub(crate) use runner::validate_storekit_stager_available;
pub use runner::{
    DirectExecutedPass, DirectSwiftTestingPassRequest, DirectTestPassContext,
    DirectXctestPassRequest, StoreKitStageFn,
};

/// Maximum `.xctestplan` file size accepted by the confined reader (2 MiB, matching `.xcscheme`).
pub const MAX_XCTESTPLAN_BYTES: u64 = 2 * 1024 * 1024;

/// Environment variable carrying a JSON array of Swift Testing `--skip` regexes for hosted runs.
pub const XCLOOM_ST_SKIPS_ENV: &str = "XCLOOM_ST_SKIPS";

/// Environment variable naming the atomic JSON status file written by XCLoom's hosted iOS
/// Simulator test inject dylibs before process exit.
pub const XCLOOM_HOSTED_TEST_STATUS_PATH_ENV: &str = "XCLOOM_HOSTED_TEST_STATUS_PATH";

/// Canonical `host_launch` JSON field value when hosted iOS Simulator tests run via
/// `xcrun simctl launch --console --terminate-running-process`.
pub const HOSTED_LAUNCH_KIND: &str = "launch";

/// One entry in `.xctestplan` `environmentVariableEntries`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct XctestplanEnvEntry {
    pub key: String,
    pub value: String,
    pub enabled: bool,
}

/// One entry in `.xctestplan` `commandLineArgumentEntries`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct XctestplanArgEntry {
    pub argument: String,
    pub enabled: bool,
}

/// Target reference inside `.xctestplan` (`testTargets[*].target` or `targetForVariableExpansion`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct XctestplanTargetRef {
    pub container_path: String,
    pub identifier: String,
    pub name: String,
}

/// Parsed subset of `.xctestplan` `defaultOptions` or `configurations[*].options`.
///
/// `environment_variables` and `command_line_arguments` distinguish `None` (absent in JSON,
/// inheriting `defaultOptions`) from `Some(entries)` (present in JSON, replacing `defaultOptions`
/// completely even when empty or all entries have `enabled: false`, matching real Xcode 27.2).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct XctestplanOptions {
    pub language: Option<String>,
    pub region: Option<String>,
    pub environment_variables: Option<Vec<XctestplanEnvEntry>>,
    pub command_line_arguments: Option<Vec<XctestplanArgEntry>>,
    pub target_for_variable_expansion: Option<XctestplanTargetRef>,
}

/// One configuration entry in `.xctestplan` `configurations`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct XctestplanConfiguration {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub options: XctestplanOptions,
}

/// One test target entry in `.xctestplan` `testTargets`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct XctestplanTarget {
    pub target: XctestplanTargetRef,
    pub enabled: bool,
    pub skipped_tests: Vec<String>,
    pub selected_tests: Vec<String>,
    pub selection_is_allowlist: bool,
    pub parallelizable: Option<bool>,
}

/// Parsed `.xctestplan` JSON document plus every fail-closed unsupported-feature finding.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedXctestplan {
    pub version: Option<u64>,
    pub default_options: XctestplanOptions,
    pub configurations: Vec<XctestplanConfiguration>,
    pub test_targets: Vec<XctestplanTarget>,
    pub unsupported_issues: Vec<UnsupportedInput>,
}

/// Per-target test selection rules from either an `.xctestplan` or an `.xcscheme` `<TestableReference>`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetTestSelection {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_tests: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub selected_tests: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub selection_is_allowlist: bool,
}

/// Unified test configuration resolved from an `.xcscheme` (either its active `.xctestplan` or
/// its inline `<Testables>` + `<TestAction>`/`<LaunchAction>` env & args).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvedSchemeTestConfig {
    pub uses_test_plan: bool,
    pub test_plan_path: Option<PathBuf>,
    pub active_configurations: Vec<String>,
    pub plan_options: Option<(XctestplanOptions, Vec<XctestplanConfiguration>)>,
    pub testable_names: Vec<String>,
    pub per_target_selection: BTreeMap<String, TargetTestSelection>,
    pub raw_environment: Vec<(String, String)>,
    pub raw_arguments: Vec<String>,
    pub variable_expansion_target: Option<String>,
    pub unsupported_issues: Vec<UnsupportedInput>,
}

impl ResolvedSchemeTestConfig {
    fn merge_selection(&mut self, name: &str, skip: &[String], only: &[String], allowlist: bool) {
        let entry = self
            .per_target_selection
            .entry(name.to_owned())
            .or_default();
        entry.selection_is_allowlist |= allowlist;
        let only = if allowlist { only } else { &[] };
        for (target, source) in [
            (&mut entry.skipped_tests, skip),
            (&mut entry.selected_tests, only),
        ] {
            for id in source {
                if !target.contains(id) {
                    target.push(id.clone());
                }
            }
        }
    }

    /// Compare a retry with its failing run without persisting plan arguments or environment.
    pub fn retry_inputs(&self) -> BTreeMap<String, String> {
        let mut inputs = BTreeMap::new();
        if let Some((defaults, plans)) = &self.plan_options {
            for plan in plans.iter().filter(|c| c.enabled) {
                let opts = &plan.options;
                let (mut env, args, target) = merge_xctestplan_options(defaults, Some(opts));
                env.sort_unstable();
                let language = opts.language.as_ref().or(defaults.language.as_ref());
                let region = opts.region.as_ref().or(defaults.region.as_ref());
                let bytes = serde_json::to_vec(&(env, args, target, language, region))
                    .expect("test plan strings serialize to JSON");
                inputs.insert(plan.name.clone(), xcloom_core::sha256_hex(&bytes));
            }
        }
        inputs
    }
}

/// Canonical bounded, symlink-refusing `.xctestplan` reader.
pub fn read_xctestplan_file(path: &Path, confine_root: Option<&Path>) -> Result<String, String> {
    let bytes = read_bounded_regular_bytes(path, MAX_XCTESTPLAN_BYTES, confine_root)
        .map_err(|err| err.short_reason())?;
    String::from_utf8(bytes).map_err(|_| "file is not UTF-8".to_string())
}

fn push_plan_issue(issues: &mut Vec<UnsupportedInput>, target: Option<&str>, msg: String) {
    issues.push(UnsupportedInput::new("test-plan", target, msg));
}

fn parse_target_ref(
    val: &Value,
    label: &str,
    field_name: &str,
    issues: &mut Vec<UnsupportedInput>,
) -> Option<XctestplanTargetRef> {
    let Some(obj) = val.as_object() else {
        push_plan_issue(
            issues,
            None,
            format!("test plan '{label}' has non-object '{field_name}'"),
        );
        return None;
    };
    let mut out = XctestplanTargetRef::default();
    for (k, v) in obj {
        let field = match k.as_str() {
            "containerPath" => &mut out.container_path,
            "identifier" => &mut out.identifier,
            "name" => &mut out.name,
            other => {
                push_plan_issue(
                    issues,
                    None,
                    format!("test plan '{label}' uses unsupported '{field_name}.{other}' field"),
                );
                continue;
            }
        };
        match v.as_str() {
            Some(value) => *field = value.trim().to_owned(),
            None => push_plan_issue(
                issues,
                None,
                format!("test plan '{label}' has non-string '{field_name}.{k}'"),
            ),
        }
    }
    Some(out)
}

fn is_disabled_toggle_value(val: &Value) -> bool {
    match val {
        Value::Bool(false) => true,
        Value::Object(map) => {
            map.len() == 1
                && map
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .is_some_and(|enabled| !enabled)
        }
        _ => false,
    }
}

/// Xcode executes the configurations itself. Direct must reproduce all their options.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PlanUse {
    Direct,
    XcodeSelection,
}

fn parse_options_object(
    purpose: PlanUse,
    val: &Value,
    label: &str,
    scope: &str,
    issues: &mut Vec<UnsupportedInput>,
) -> XctestplanOptions {
    let mut opts = XctestplanOptions::default();
    let Some(obj) = val.as_object() else {
        push_plan_issue(
            issues,
            None,
            format!("test plan '{label}' has non-object '{scope}'"),
        );
        return opts;
    };

    for (k, v) in obj {
        match k.as_str() {
            "environmentVariableEntries" => {
                let Some(arr) = v.as_array() else {
                    push_plan_issue(
                        issues,
                        None,
                        format!(
                            "test plan '{label}' has non-array '{scope}.environmentVariableEntries'"
                        ),
                    );
                    continue;
                };
                let mut parsed_envs = Vec::new();
                for entry in arr {
                    let Some(eobj) = entry.as_object() else {
                        push_plan_issue(
                            issues,
                            None,
                            format!("test plan '{label}' has non-object entry in '{scope}.environmentVariableEntries'"),
                        );
                        continue;
                    };
                    let mut key = String::new();
                    let mut value = String::new();
                    let mut enabled = true;
                    for (ek, ev) in eobj {
                        match ek.as_str() {
                            "key" => match ev.as_str() {
                                Some(s) => key = s.to_string(),
                                None => push_plan_issue(
                                    issues,
                                    None,
                                    format!("test plan '{label}' has non-string env entry 'key' in '{scope}'"),
                                ),
                            },
                            "value" => match ev.as_str() {
                                Some(s) => value = s.to_string(),
                                None => push_plan_issue(
                                    issues,
                                    None,
                                    format!("test plan '{label}' has non-string env entry 'value' in '{scope}'"),
                                ),
                            },
                            "enabled" => match ev.as_bool() {
                                Some(b) => enabled = b,
                                None => push_plan_issue(
                                    issues,
                                    None,
                                    format!("test plan '{label}' has non-boolean env entry 'enabled' in '{scope}'"),
                                ),
                            },
                            other => push_plan_issue(
                                issues,
                                None,
                                format!("test plan '{label}' uses unsupported env entry field '{other}' in '{scope}'"),
                            ),
                        }
                    }
                    if key.trim().is_empty() {
                        push_plan_issue(
                            issues,
                            None,
                            format!(
                                "test plan '{label}' has empty environmentVariableEntries key in '{scope}'"
                            ),
                        );
                    } else {
                        parsed_envs.push(XctestplanEnvEntry {
                            key,
                            value,
                            enabled,
                        });
                    }
                }
                opts.environment_variables = Some(parsed_envs);
            }
            "commandLineArgumentEntries" => {
                let Some(arr) = v.as_array() else {
                    push_plan_issue(
                        issues,
                        None,
                        format!(
                            "test plan '{label}' has non-array '{scope}.commandLineArgumentEntries'"
                        ),
                    );
                    continue;
                };
                let mut parsed_args = Vec::new();
                for entry in arr {
                    let Some(eobj) = entry.as_object() else {
                        push_plan_issue(
                            issues,
                            None,
                            format!("test plan '{label}' has non-object entry in '{scope}.commandLineArgumentEntries'"),
                        );
                        continue;
                    };
                    let mut argument = String::new();
                    let mut enabled = true;
                    for (ek, ev) in eobj {
                        match ek.as_str() {
                            "argument" => match ev.as_str() {
                                Some(s) => argument = s.to_string(),
                                None => push_plan_issue(
                                    issues,
                                    None,
                                    format!("test plan '{label}' has non-string arg entry 'argument' in '{scope}'"),
                                ),
                            },
                            "enabled" => match ev.as_bool() {
                                Some(b) => enabled = b,
                                None => push_plan_issue(
                                    issues,
                                    None,
                                    format!("test plan '{label}' has non-boolean arg entry 'enabled' in '{scope}'"),
                                ),
                            },
                            other => push_plan_issue(
                                issues,
                                None,
                                format!("test plan '{label}' uses unsupported arg entry field '{other}' in '{scope}'"),
                            ),
                        }
                    }
                    if !argument.is_empty() {
                        parsed_args.push(XctestplanArgEntry { argument, enabled });
                    }
                }
                opts.command_line_arguments = Some(parsed_args);
            }
            "targetForVariableExpansion" => {
                opts.target_for_variable_expansion =
                    parse_target_ref(v, label, &format!("{scope}.targetForVariableExpansion"), issues);
            }
            "codeCoverage" => {
                if v.as_bool() != Some(false)
                    && (purpose == PlanUse::Direct || !v.is_boolean())
                {
                    push_plan_issue(
                        issues,
                        None,
                        format!("test plan '{label}' enables codeCoverage in '{scope}'"),
                    );
                }
            }
            "addressSanitizer"
            | "addressSanitizerEnabled"
            | "threadSanitizer"
            | "threadSanitizerEnabled"
            | "undefinedBehaviorSanitizer"
            | "undefinedBehaviorSanitizerEnabled"
            | "mainThreadCheckerEnabled"
            | "guardMalloc"
            | "guardMallocEnabled"
            | "mallocGuardEdges"
            | "mallocScribble"
            | "testTimeoutsEnabled"
            | "performanceAntipatternCheckerEnabled"
            | "relaunchTestsForEachRepetition" => {
                if !is_disabled_toggle_value(v) {
                    push_plan_issue(
                        issues,
                        None,
                        format!("test plan '{label}' enables unsupported option '{k}' in '{scope}'"),
                    );
                }
            }
            "language" | "region" => match v.as_str() {
                Some(s) if purpose == PlanUse::XcodeSelection => {
                    if k == "language" { opts.language = Some(s.into()); } else { opts.region = Some(s.into()); }
                }
                Some(s) if s.trim().is_empty() => {}
                Some(s) => push_plan_issue(
                    issues,
                    None,
                    format!(
                        "test plan '{label}' sets unsupported localization override {k}=\"{s}\" in '{scope}'"
                    ),
                ),
                None => push_plan_issue(
                    issues,
                    None,
                    format!("test plan '{label}' sets non-string {k} in '{scope}'"),
                ),
            },
            "testExecutionOrdering" | "testRepetitionMode" => {
                let supported = if k == "testExecutionOrdering" { "alphabetical" } else { "none" };
                let message = match v.as_str() {
                    Some(s) if s.eq_ignore_ascii_case(supported) => continue,
                    Some(s) => format!("sets unsupported {k}={s:?}"),
                    None => format!("sets non-string {k}"),
                };
                push_plan_issue(issues, None, format!("test plan '{label}' {message} in '{scope}'"));
            }
            "maximumTestRepetitions" => {
                if v.as_u64() != Some(1) {
                    push_plan_issue(
                        issues,
                        None,
                        format!("test plan '{label}' sets unsupported maximumTestRepetitions in '{scope}'"),
                    );
                }
            }
            other => push_plan_issue(
                issues,
                None,
                format!("test plan '{label}' sets unsupported option '{other}' in '{scope}'"),
            ),
        }
    }

    opts
}

fn parse_test_id_list_or_suites(
    val: &Value,
    label: &str,
    target_name: &str,
    field: &str,
    issues: &mut Vec<UnsupportedInput>,
) -> Vec<String> {
    let mut out = Vec::new();
    match val {
        Value::Array(arr) => {
            for item in arr {
                match item.as_str() {
                    Some(s) if !s.trim().is_empty() => out.push(s.trim().to_string()),
                    _ => push_plan_issue(
                        issues,
                        Some(target_name),
                        format!(
                            "test plan '{label}' has invalid entry in {field} for '{target_name}'"
                        ),
                    ),
                }
            }
        }
        Value::Object(obj) => {
            if !obj.contains_key("suites") {
                push_plan_issue(
                    issues,
                    Some(target_name),
                    format!(
                        "test plan '{label}' object-form {field} for '{target_name}' is missing required 'suites' field"
                    ),
                );
            }
            for (k, v) in obj {
                if k != "suites" {
                    push_plan_issue(
                        issues,
                        Some(target_name),
                        format!(
                            "test plan '{label}' uses unsupported {field}.{k} field for '{target_name}'"
                        ),
                    );
                    continue;
                }
                let Some(suites) = v.as_array() else {
                    push_plan_issue(
                        issues,
                        Some(target_name),
                        format!(
                            "test plan '{label}' has non-array {field}.suites for '{target_name}'"
                        ),
                    );
                    continue;
                };
                for suite in suites {
                    let Some(sobj) = suite.as_object() else {
                        push_plan_issue(
                            issues,
                            Some(target_name),
                            format!("test plan '{label}' has non-object suite entry in {field} for '{target_name}'"),
                        );
                        continue;
                    };
                    let mut suite_name = String::new();
                    let mut saw_name_field = false;
                    let mut funcs: Option<Vec<String>> = None;
                    for (sk, sv) in sobj {
                        match sk.as_str() {
                            "name" => {
                                saw_name_field = true;
                                match sv.as_str() {
                                    Some(s) if !s.trim().is_empty() => {
                                        suite_name = s.trim().to_string();
                                    }
                                    _ => push_plan_issue(
                                        issues,
                                        Some(target_name),
                                        format!("test plan '{label}' has invalid suite name in {field} for '{target_name}'"),
                                    ),
                                }
                            }
                            "testFunctions" => {
                                let Some(farr) = sv.as_array() else {
                                    push_plan_issue(
                                        issues,
                                        Some(target_name),
                                        format!("test plan '{label}' has non-array testFunctions in {field} for '{target_name}'"),
                                    );
                                    continue;
                                };
                                let mut parsed_funcs = Vec::new();
                                for f in farr {
                                    match f.as_str() {
                                        Some(s) if !s.trim().is_empty() => {
                                            parsed_funcs.push(s.trim().to_string());
                                        }
                                        _ => push_plan_issue(
                                            issues,
                                            Some(target_name),
                                            format!("test plan '{label}' has invalid testFunctions entry in {field} for '{target_name}'"),
                                        ),
                                    }
                                }
                                funcs = Some(parsed_funcs);
                            }
                            other => push_plan_issue(
                                issues,
                                Some(target_name),
                                format!(
                                    "test plan '{label}' uses unsupported suite field '{other}' in {field} for '{target_name}'"
                                ),
                            ),
                        }
                    }
                    if !saw_name_field {
                        push_plan_issue(
                            issues,
                            Some(target_name),
                            format!(
                                "test plan '{label}' suite entry in {field} for '{target_name}' is missing required 'name'"
                            ),
                        );
                    } else if !suite_name.is_empty() {
                        match funcs {
                            Some(f_list) if !f_list.is_empty() => {
                                for f in f_list {
                                    out.push(format!("{suite_name}/{f}"));
                                }
                            }
                            Some(_) => {
                                push_plan_issue(
                                    issues,
                                    Some(target_name),
                                    format!("test plan '{label}' has empty testFunctions for suite '{suite_name}' in {field}"),
                                );
                            }
                            None => out.push(suite_name),
                        }
                    }
                }
            }
        }
        _ => push_plan_issue(
            issues,
            Some(target_name),
            format!("test plan '{label}' has unsupported {field} type for '{target_name}'"),
        ),
    }
    out
}

/// Strictly parse an Apple `.xctestplan` JSON string, failing closed on malformed JSON, unknown
/// keys, or unsupported options.
pub fn parse_xctestplan_json(raw: &str, label: &str) -> Result<ParsedXctestplan, String> {
    parse_plan(raw, label, PlanUse::Direct)
}

fn parse_plan(raw: &str, label: &str, purpose: PlanUse) -> Result<ParsedXctestplan, String> {
    let val: Value = serde_json::from_str(raw).map_err(|err| format!("malformed JSON: {err}"))?;
    let Some(root) = val.as_object() else {
        return Err("root JSON value is not an object".to_string());
    };

    let mut parsed = ParsedXctestplan::default();
    for (k, v) in root {
        match k.as_str() {
            "version" => match v.as_u64() {
                Some(1) => parsed.version = Some(1),
                Some(other) => push_plan_issue(
                    &mut parsed.unsupported_issues,
                    None,
                    format!("test plan '{label}' uses unsupported schema version {other}"),
                ),
                None => push_plan_issue(
                    &mut parsed.unsupported_issues,
                    None,
                    format!("test plan '{label}' has non-integer version"),
                ),
            },
            "defaultOptions" => {
                parsed.default_options = parse_options_object(
                    purpose,
                    v,
                    label,
                    "defaultOptions",
                    &mut parsed.unsupported_issues,
                );
            }
            "configurations" => {
                let Some(arr) = v.as_array() else {
                    push_plan_issue(
                        &mut parsed.unsupported_issues,
                        None,
                        format!("test plan '{label}' has non-array 'configurations'"),
                    );
                    continue;
                };
                for (idx, cfg_val) in arr.iter().enumerate() {
                    let Some(cobj) = cfg_val.as_object() else {
                        push_plan_issue(
                            &mut parsed.unsupported_issues,
                            None,
                            format!(
                                "test plan '{label}' has non-object configuration at index {idx}"
                            ),
                        );
                        continue;
                    };
                    let mut cfg = XctestplanConfiguration {
                        enabled: true,
                        ..Default::default()
                    };
                    let cfg_scope = cobj
                        .get("name")
                        .and_then(Value::as_str)
                        .map(|n| format!("configurations[{n}]"))
                        .unwrap_or_else(|| format!("configurations[{idx}]"));
                    for (ck, cv) in cobj {
                        match ck.as_str() {
                            "id" => match cv.as_str() {
                                Some(s) => cfg.id = s.to_string(),
                                None => push_plan_issue(
                                    &mut parsed.unsupported_issues,
                                    None,
                                    format!("test plan '{label}' has non-string id in {cfg_scope}"),
                                ),
                            },
                            "name" => match cv.as_str() {
                                Some(s) => cfg.name = s.to_string(),
                                None => push_plan_issue(
                                    &mut parsed.unsupported_issues,
                                    None,
                                    format!("test plan '{label}' has non-string name in {cfg_scope}"),
                                ),
                            },
                            "enabled" => match cv.as_bool() {
                                Some(b) => cfg.enabled = b,
                                None => push_plan_issue(
                                    &mut parsed.unsupported_issues,
                                    None,
                                    format!("test plan '{label}' has non-boolean enabled in {cfg_scope}"),
                                ),
                            },
                            "options" => {
                                cfg.options = parse_options_object(
                                    purpose,
                                    cv,
                                    label,
                                    &format!("{cfg_scope}.options"),
                                    &mut parsed.unsupported_issues,
                                );
                            }
                            other => push_plan_issue(
                                &mut parsed.unsupported_issues,
                                None,
                                format!("test plan '{label}' uses unsupported configuration field '{other}' in {cfg_scope}"),
                            ),
                        }
                    }
                    parsed.configurations.push(cfg);
                }
            }
            "testTargets" => {
                let Some(arr) = v.as_array() else {
                    push_plan_issue(
                        &mut parsed.unsupported_issues,
                        None,
                        format!("test plan '{label}' has non-array 'testTargets'"),
                    );
                    continue;
                };
                for (idx, t_val) in arr.iter().enumerate() {
                    let Some(tobj) = t_val.as_object() else {
                        push_plan_issue(
                            &mut parsed.unsupported_issues,
                            None,
                            format!("test plan '{label}' has non-object testTarget at index {idx}"),
                        );
                        continue;
                    };
                    let mut target = XctestplanTarget {
                        enabled: true,
                        ..Default::default()
                    };
                    let tlabel = tobj
                        .get("target")
                        .and_then(Value::as_object)
                        .and_then(|o| o.get("name"))
                        .and_then(Value::as_str)
                        .unwrap_or("unnamed")
                        .to_string();
                    for (tk, tv) in tobj {
                        match tk.as_str() {
                            "target" => {
                                if let Some(tref) = parse_target_ref(
                                    tv,
                                    label,
                                    &format!("testTargets[{idx}].target"),
                                    &mut parsed.unsupported_issues,
                                ) {
                                    target.target = tref;
                                }
                            }
                            "enabled" => match tv.as_bool() {
                                Some(b) => target.enabled = b,
                                None => push_plan_issue(
                                    &mut parsed.unsupported_issues,
                                    Some(&tlabel),
                                    format!("test plan '{label}' has non-boolean enabled on target '{tlabel}'"),
                                ),
                            },
                            "parallelizable" => match tv.as_bool() {
                                Some(b) => target.parallelizable = Some(b),
                                None => push_plan_issue(
                                    &mut parsed.unsupported_issues,
                                    Some(&tlabel),
                                    format!("test plan '{label}' has non-boolean parallelizable on target '{tlabel}'"),
                                ),
                            },
                            "skippedTests" => {
                                target.skipped_tests = parse_test_id_list_or_suites(
                                    tv,
                                    label,
                                    &tlabel,
                                    "skippedTests",
                                    &mut parsed.unsupported_issues,
                                );
                            }
                            "selectedTests" => {
                                target.selection_is_allowlist = true;
                                target.selected_tests = parse_test_id_list_or_suites(
                                    tv,
                                    label,
                                    &tlabel,
                                    "selectedTests",
                                    &mut parsed.unsupported_issues,
                                );
                            }
                            other => push_plan_issue(
                                &mut parsed.unsupported_issues,
                                Some(&tlabel),
                                format!(
                                    "test plan '{label}' target '{tlabel}' uses unsupported option '{other}'"
                                ),
                            ),
                        }
                    }
                    if target.target.name.is_empty() {
                        push_plan_issue(
                            &mut parsed.unsupported_issues,
                            None,
                            format!("test plan '{label}' testTarget at index {idx} is missing target.name"),
                        );
                    }
                    parsed.test_targets.push(target);
                }
            }
            other => push_plan_issue(
                &mut parsed.unsupported_issues,
                None,
                format!("test plan '{label}' uses unsupported top-level field '{other}'"),
            ),
        }
    }

    Ok(parsed)
}

fn is_reserved_test_harness_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    upper.starts_with("DYLD_")
        || upper.starts_with("SIMCTL_CHILD_")
        || upper.starts_with("XCLOOM_")
        || key.eq_ignore_ascii_case("SWIFT_TESTING_ENABLED")
        || key.eq_ignore_ascii_case("XCTestBundlePath")
        || key.eq_ignore_ascii_case("XCTestConfigurationFilePath")
        || key.eq_ignore_ascii_case("XCTestSessionIdentifier")
        || key.eq_ignore_ascii_case("XCInjectBundleInto")
}

fn is_valid_env_key(key: &str) -> bool {
    !key.is_empty()
        && !key.contains('=')
        && !key
            .bytes()
            .any(|b| b < 0x20 || b == 0x7f || b.is_ascii_whitespace())
}

fn validate_test_identifier_syntax(id: &str) -> bool {
    let trimmed = id.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    let parts: Vec<&str> = trimmed.split('/').collect();
    !parts.is_empty() && parts.iter().all(|p| !p.trim().is_empty())
}

fn validate_env_and_selection(
    scheme: &str,
    env: &[(String, String)],
    args: &[String],
    per_target: &BTreeMap<String, TargetTestSelection>,
    issues: &mut Vec<UnsupportedInput>,
) {
    for (k, v) in env {
        if !is_valid_env_key(k) {
            issues.push(UnsupportedInput::new(
                "test-environment",
                None,
                format!("scheme '{scheme}' sets invalid test environment variable key '{k}'"),
            ));
            continue;
        }
        if v.contains('\0') {
            issues.push(UnsupportedInput::new(
                "test-environment",
                None,
                format!("scheme '{scheme}' test environment variable '{k}' contains a NUL byte"),
            ));
        }
        if is_reserved_test_harness_env_key(k) {
            issues.push(UnsupportedInput::new(
                "test-environment",
                None,
                format!("scheme '{scheme}' sets harness-reserved test environment variable '{k}'"),
            ));
        }
    }
    for arg in args {
        if arg.contains('\0') {
            issues.push(UnsupportedInput::new(
                "test-environment",
                None,
                format!("scheme '{scheme}' test launch argument contains a NUL byte"),
            ));
        }
    }
    for (target, sel) in per_target {
        for (kind, ids) in [
            ("skipped", &sel.skipped_tests),
            ("selected", &sel.selected_tests),
        ] {
            for id in ids {
                if !validate_test_identifier_syntax(id) {
                    issues.push(UnsupportedInput::new(
                        "test-selection",
                        Some(target),
                        format!("scheme '{scheme}' has malformed {kind} test identifier '{id}'"),
                    ));
                }
            }
        }
        if sel.selection_is_allowlist && sel.selected_tests.is_empty() {
            issues.push(UnsupportedInput::new(
                "test-selection",
                Some(target),
                format!("scheme '{scheme}' enables test selection allowlist with zero selected tests for '{target}'"),
            ));
        }
    }
}

fn merge_xctestplan_options(
    defaults: &XctestplanOptions,
    cfg: Option<&XctestplanOptions>,
) -> (Vec<(String, String)>, Vec<String>, Option<String>) {
    // Verified empirically on Xcode 27.2: when a configuration specifies
    // `environmentVariableEntries` or `commandLineArgumentEntries`, Xcode REPLACES the entire
    // list from `defaultOptions` (even when `[]` or all entries have `enabled: false`). Only
    // when omitted (`None`) does the configuration inherit `defaultOptions`.
    let active_env_entries = cfg
        .and_then(|c| c.environment_variables.as_deref())
        .or(defaults.environment_variables.as_deref())
        .unwrap_or(&[]);
    let mut env_order: Vec<String> = Vec::new();
    let mut env_map: BTreeMap<String, String> = BTreeMap::new();
    for entry in active_env_entries {
        if entry.enabled {
            if !env_map.contains_key(&entry.key) {
                env_order.push(entry.key.clone());
            }
            env_map.insert(entry.key.clone(), entry.value.clone());
        }
    }
    let env: Vec<(String, String)> = env_order
        .into_iter()
        .filter_map(|k| env_map.remove(&k).map(|val| (k, val)))
        .collect();

    let active_arg_entries = cfg
        .and_then(|c| c.command_line_arguments.as_deref())
        .or(defaults.command_line_arguments.as_deref())
        .unwrap_or(&[]);
    let args: Vec<String> = active_arg_entries
        .iter()
        .filter(|a| a.enabled)
        .map(|a| a.argument.clone())
        .collect();

    let var_target = cfg
        .and_then(|c| c.target_for_variable_expansion.as_ref())
        .or(defaults.target_for_variable_expansion.as_ref())
        .map(|t| t.name.clone())
        .filter(|s| !s.is_empty());

    (env, args, var_target)
}

fn resolve_test_plan_reference_path(
    scheme_file: &Path,
    reference: &str,
    confine_root: Option<&Path>,
) -> Result<PathBuf, String> {
    let trimmed = reference.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("test plan reference is empty or contains control characters".to_string());
    }
    let Some(rel_raw) = trimmed.strip_prefix("container:") else {
        return Err(format!(
            "unsupported test plan reference prefix '{trimmed}' (only container: references are supported)"
        ));
    };
    let rel = rel_raw.trim();
    if rel.is_empty() || Path::new(rel).is_absolute() {
        return Err(format!("invalid test plan relative path '{trimmed}'"));
    }
    if !Path::new(rel)
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("xctestplan"))
    {
        return Err(format!(
            "test plan '{trimmed}' does not end with .xctestplan"
        ));
    }
    let owner_container = scheme_file
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .unwrap_or(scheme_file);
    // A package stores schemes under .swiftpm/xcode, but its container is the package root.
    let parent = owner_container.parent().unwrap_or(owner_container);
    let container_parent = if owner_container.ends_with(".swiftpm/xcode") {
        parent.parent().unwrap_or(parent)
    } else {
        parent
    };
    let candidate = container_parent.join(rel);
    if let Some(root) = confine_root {
        let effective_root = if root.as_os_str().is_empty() {
            Path::new(".")
        } else {
            root
        };
        let canon_root = fs::canonicalize(effective_root)
            .map_err(|_| "confinement root cannot be resolved".to_string())?;
        // Check symlink_metadata first so symlinks are caught cleanly before canonicalize.
        let meta = fs::symlink_metadata(&candidate).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                format!("test plan '{rel}' does not exist")
            } else {
                format!("test plan '{rel}' cannot be inspected: {err}")
            }
        })?;
        if meta.file_type().is_symlink() {
            return Err(format!("test plan '{rel}' is a symbolic link"));
        }
        let canon_cand = fs::canonicalize(&candidate)
            .map_err(|err| format!("test plan '{rel}' cannot be resolved: {err}"))?;
        if !canon_cand.starts_with(&canon_root) || canon_cand == canon_root {
            return Err(format!(
                "test plan '{rel}' resolves outside the project root"
            ));
        }
        return Ok(canon_cand);
    }
    if Path::new(rel)
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!("test plan '{rel}' escapes project root via '..'"));
    }
    Ok(candidate)
}

/// Resolve an `.xcscheme`'s full test execution configuration (test targets, per-target skipped
/// and selected tests, raw environment variables, raw CLI arguments, variable-expansion target,
/// and any fail-closed unsupported inputs) from either its active `.xctestplan` or its inline
/// `<Testables>` and `<TestAction>`/`<LaunchAction>` settings.
pub fn resolve_scheme_test_config_for_file(
    scheme_file: &Path,
    parsed: &ParsedXcscheme,
    confine_root: Option<&Path>,
    selected_plan: Option<&str>,
) -> ResolvedSchemeTestConfig {
    resolve_config(
        scheme_file,
        parsed,
        confine_root,
        selected_plan,
        PlanUse::Direct,
    )
}

pub(crate) fn resolve_config(
    scheme_file: &Path,
    parsed: &ParsedXcscheme,
    confine_root: Option<&Path>,
    selected_plan: Option<&str>,
    purpose: PlanUse,
) -> ResolvedSchemeTestConfig {
    let scheme = scheme_file
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("scheme");
    let mut resolved = ResolvedSchemeTestConfig::default();

    if parsed.has_test_plans_element || !parsed.test_plan_refs.is_empty() {
        resolved.uses_test_plan = true;
        if parsed.test_plan_refs.is_empty() {
            push_plan_issue(
                &mut resolved.unsupported_issues,
                None,
                format!(
                    "scheme '{scheme}' declares <TestPlans> with no <TestPlanReference> entries"
                ),
            );
            return resolved;
        }
        let chosen = if let Some(req) = selected_plan.map(str::trim).filter(|s| !s.is_empty()) {
            let matches: Vec<_> = parsed
                .test_plan_refs
                .iter()
                .filter(|r| {
                    let stripped = r
                        .reference
                        .strip_prefix("container:")
                        .unwrap_or(&r.reference);
                    let p = Path::new(stripped);
                    stripped == req
                        || p.file_name().and_then(|s| s.to_str()) == Some(req)
                        || p.file_stem().and_then(|s| s.to_str()) == Some(req)
                })
                .collect();
            if matches.len() == 1 {
                matches[0]
            } else {
                push_plan_issue(
                    &mut resolved.unsupported_issues,
                    None,
                    format!(
                        "scheme '{scheme}' does not uniquely match requested test plan '{req}'"
                    ),
                );
                return resolved;
            }
        } else {
            let defaults: Vec<_> = parsed
                .test_plan_refs
                .iter()
                .filter(|r| r.is_default)
                .collect();
            if defaults.len() == 1 {
                defaults[0]
            } else if defaults.is_empty() && parsed.test_plan_refs.len() == 1 {
                &parsed.test_plan_refs[0]
            } else {
                push_plan_issue(
                    &mut resolved.unsupported_issues,
                    None,
                    format!(
                        "scheme '{scheme}' has ambiguous default test plan ({} refs, {} marked default)",
                        parsed.test_plan_refs.len(),
                        defaults.len()
                    ),
                );
                return resolved;
            }
        };

        let display_ref = chosen
            .reference
            .strip_prefix("container:")
            .unwrap_or(&chosen.reference);
        let context = format!("scheme '{scheme}' test plan '{display_ref}'");
        let plan = resolve_test_plan_reference_path(scheme_file, &chosen.reference, confine_root)
            .map_err(|why| format!("{context}: {why}"))
            .and_then(|path| {
                resolved.test_plan_path = Some(path.clone());
                let raw = read_xctestplan_file(&path, confine_root)
                    .map_err(|why| format!("{context} {why}"))?;
                parse_plan(&raw, display_ref, purpose)
                    .map_err(|why| format!("{context} could not be parsed: {why}"))
            });
        let plan = match plan {
            Ok(plan) => plan,
            Err(why) => {
                push_plan_issue(&mut resolved.unsupported_issues, None, why);
                return resolved;
            }
        };
        resolved.unsupported_issues.extend(plan.unsupported_issues);

        let active_cfgs: Vec<&XctestplanConfiguration> =
            plan.configurations.iter().filter(|c| c.enabled).collect();
        if purpose == PlanUse::XcodeSelection {
            resolved.active_configurations = active_cfgs.iter().map(|c| c.name.clone()).collect();
        }
        let active_cfg = match active_cfgs.len() {
            0 => {
                push_plan_issue(
                    &mut resolved.unsupported_issues,
                    None,
                    format!(
                        "scheme '{scheme}' test plan '{display_ref}' has no enabled configurations"
                    ),
                );
                None
            }
            1 => Some(active_cfgs[0]),
            _ if purpose == PlanUse::XcodeSelection => None,
            n => {
                push_plan_issue(
                    &mut resolved.unsupported_issues,
                    None,
                    format!(
                        "scheme '{scheme}' test plan '{display_ref}' defines {n} active configurations (multi-configuration fan-out is unsupported)"
                    ),
                );
                None
            }
        };

        let (env, args, var_target) =
            merge_xctestplan_options(&plan.default_options, active_cfg.map(|c| &c.options));
        resolved.raw_environment = env;
        resolved.raw_arguments = args;
        resolved.variable_expansion_target = var_target;
        if purpose == PlanUse::XcodeSelection {
            resolved.plan_options = Some((plan.default_options, plan.configurations));
        }

        for t in plan.test_targets.iter().filter(|t| t.enabled) {
            let tname = t.target.name.trim();
            if tname.is_empty() {
                continue;
            }
            if !t.target.container_path.is_empty() {
                let stripped = t
                    .target
                    .container_path
                    .strip_prefix("container:")
                    .unwrap_or(&t.target.container_path);
                if !stripped.to_ascii_lowercase().ends_with(".xcodeproj") {
                    push_plan_issue(
                        &mut resolved.unsupported_issues,
                        Some(tname),
                        format!(
                            "scheme '{scheme}' test plan '{display_ref}' includes non-xcodeproj test target '{tname}' ({})",
                            t.target.container_path
                        ),
                    );
                }
            }
            if !resolved.testable_names.iter().any(|x| x == tname) {
                resolved.testable_names.push(tname.to_string());
            }
            resolved.merge_selection(
                tname,
                &t.skipped_tests,
                &t.selected_tests,
                t.selection_is_allowlist,
            );
        }
        if resolved.testable_names.is_empty() {
            push_plan_issue(
                &mut resolved.unsupported_issues,
                None,
                format!("scheme '{scheme}' test plan '{display_ref}' has no enabled test targets"),
            );
        }

        validate_env_and_selection(
            scheme,
            &resolved.raw_environment,
            &resolved.raw_arguments,
            &resolved.per_target_selection,
            &mut resolved.unsupported_issues,
        );
        return resolved;
    }

    // Inline `<Testables>` + `<TestAction>` / `<LaunchAction>` env & args.
    for t in parsed.testables.iter().filter(|t| !t.skipped) {
        let name = t.buildable.blueprint_name.trim();
        if name.is_empty() {
            continue;
        }
        if !resolved.testable_names.iter().any(|x| x == name) {
            resolved.testable_names.push(name.to_string());
        }
        if !t.skipped_tests.is_empty() || t.selection_is_allowlist {
            resolved.merge_selection(
                name,
                &t.skipped_tests,
                &t.selected_tests,
                t.selection_is_allowlist,
            );
        }
    }

    match parsed.test_uses_launch_args_env {
        Some(true) => {
            resolved.raw_environment = parsed.launch_args_env.environment_entries.clone();
            resolved.raw_arguments = parsed.launch_args_env.arguments.clone();
            resolved.variable_expansion_target = parsed
                .launch_macro_expansion
                .as_ref()
                .or(parsed.launch_runnable.as_ref())
                .or(parsed.test_macro_expansion.as_ref())
                .map(|b| b.blueprint_name.clone())
                .filter(|s| !s.is_empty());
        }
        Some(false) => {
            resolved.raw_environment = parsed.test_args_env.environment_entries.clone();
            resolved.raw_arguments = parsed.test_args_env.arguments.clone();
            resolved.variable_expansion_target = parsed
                .test_macro_expansion
                .as_ref()
                .or(parsed.launch_macro_expansion.as_ref())
                .or(parsed.launch_runnable.as_ref())
                .map(|b| b.blueprint_name.clone())
                .filter(|s| !s.is_empty());
        }
        None => {
            let has_launch = !parsed.launch_args_env.environment.is_empty()
                || !parsed.launch_args_env.arguments.is_empty();
            let has_test = !parsed.test_args_env.environment.is_empty()
                || !parsed.test_args_env.arguments.is_empty();
            if has_launch || has_test {
                resolved.unsupported_issues.push(UnsupportedInput::new(
                    "test-environment",
                    None,
                    format!(
                        "scheme '{scheme}' omits shouldUseLaunchSchemeArgsEnv while LaunchAction/TestAction defines environment variables or launch arguments"
                    ),
                ));
            }
        }
    }

    validate_env_and_selection(
        scheme,
        &resolved.raw_environment,
        &resolved.raw_arguments,
        &resolved.per_target_selection,
        &mut resolved.unsupported_issues,
    );
    resolved
}

#[cfg(test)]
#[path = "xctestplan_tests.rs"]
mod tests;
