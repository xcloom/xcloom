//! The one check of `tools/call` arguments: CLI flag names and older names listed in
//! [`ARG_ALIASES`] are renamed to the documented schema property, and any other name that is not
//! a property of the tool's `inputSchema` is rejected (JSON-RPC `-32602`) with the closest valid
//! name, so a typo never silently falls back to a default. Values must have the property's schema
//! `type` (a string `"true"` for a boolean is an error, not `false`). An argument the schema
//! lists as `required` and the call leaves out is a `usage_error` tool result instead
//! ([`missing_required`]), like the `<tool> requires `<arg>`` errors the handlers raise for
//! arguments only some actions need. An `action` outside the tool's schema `enum` is rejected the
//! same way, with the valid values and the closest one, and a spelling that differs only in case
//! or `-`/`_` is rewritten to the schema value ([`canonicalize_action`]). Other enum properties
//! are left to their handlers, many of which accept documented aliases the schema leaves out.

use serde_json::{Map, Value};

/// `(tool, alias, documented name)`. Tool `"*"` applies to every tool whose schema has the
/// documented name. The schema description of the documented name lists its aliases.
pub(super) const ARG_ALIASES: &[(&str, &str, &str)] = &[
    ("*", "repo", "repo_dir"),
    ("*", "crash", "crash_file"),
    ("*", "load_addr", "load_address"),
    ("*", "required_xcode", "xcode"),
    ("xcloom_ci", "canvas_repo", "repo_dir"),
    ("xcloom_canvas", "node", "node_id"),
    ("xcloom_canvas", "nodes", "node_ids"),
    ("xcloom_canvas", "device", "device_model"),
    ("xcloom_canvas", "posture", "duo_posture"),
    ("xcloom_canvas", "width", "width_pt"),
    ("xcloom_canvas", "height", "height_pt"),
    ("xcloom_canvas", "file", "path"),
    ("xcloom_canvas", "port", "control_port"),
    ("xcloom_canvas", "value", "numeric_value"),
    ("xcloom_canvas", "preset", "edge_or_preset"),
    ("xcloom_canvas", "video", "video_path"),
    ("xcloom_canvas", "matrix_action", "action_spec"),
    ("xcloom_toolchain", "sdk", "sdk_path"),
    ("xcloom_tunnel", "room", "room_id"),
    ("xcloom_tunnel", "token", "room_token"),
    ("xcloom_tunnel", "dylib", "dylib_path"),
    ("xcloom_tunnel", "fingerprint", "device"),
    ("xcloom_xray", "dsyms", "dsym"),
    ("xcloom_ota", "extension_profile", "extension_profiles"),
    ("xcloom_sign", "profile_dir", "profile_dirs"),
    ("xcloom_e2e", "out_dir", "artifacts_dir"),
    ("xcloom_explain", "build", "build_id"),
    ("xcloom_explain", "url", "server"),
    ("xcloom_verify", "cloud", "remote"),
];

fn applies(alias_tool: &str, tool: &str, props: &Map<String, Value>, canonical: &str) -> bool {
    (alias_tool == "*" || alias_tool == tool) && props.contains_key(canonical)
}

/// True when `alias` is a registered alias for a property of `tool`.
pub(crate) fn is_known_arg_alias(tool: &str, alias: &str) -> bool {
    ARG_ALIASES
        .iter()
        .any(|(t, a, _)| *a == alias && (*t == "*" || *t == tool))
}

/// Renames aliases in `args` to the documented names and rejects names `tool` does not accept.
/// Tools without a schema (test hooks, legacy tool aliases) are left as they are.
pub(super) fn normalize_tool_args(
    tools: &Value,
    tool: &str,
    args: &mut Map<String, Value>,
) -> Result<(), String> {
    let Some(props) = tools
        .as_array()
        .and_then(|a| a.iter().find(|t| t["name"].as_str() == Some(tool)))
        .and_then(|t| t["inputSchema"]["properties"].as_object())
    else {
        return Ok(());
    };
    for (t, alias, canonical) in ARG_ALIASES {
        if !applies(t, tool, props, canonical) {
            continue;
        }
        let Some(v) = args.remove(*alias) else {
            continue;
        };
        match args.get(*canonical) {
            Some(existing) if *existing != v => {
                return Err(format!(
                    "Invalid params: `{alias}` is another name for `{canonical}` of {tool} and the two values differ; pass only `{canonical}`"
                ));
            }
            Some(_) => {}
            None => {
                args.insert((*canonical).to_string(), v);
            }
        }
    }
    let unknown: Vec<String> = args
        .keys()
        .filter(|k| !props.contains_key(k.as_str()))
        .map(
            |k| match xcloom_core::suggest::closest_name(k, props.keys().map(String::as_str)) {
                Some(s) => format!("`{k}` (did you mean `{s}`?)"),
                None => format!("`{k}`"),
            },
        )
        .collect();
    if !unknown.is_empty() {
        let valid: Vec<&str> = props.keys().map(String::as_str).collect();
        return Err(format!(
            "Invalid params: {tool} has no argument {}; valid arguments: {}",
            unknown.join(", "),
            valid.join(", ")
        ));
    }
    canonicalize_platform_args(tool, props, args)?;
    let wrong: Vec<String> = args
        .iter()
        .filter_map(|(k, v)| type_error(k, v, &props[k.as_str()]))
        .collect();
    if !wrong.is_empty() {
        return Err(format!("Invalid params: {tool}: {}", wrong.join("; ")));
    }
    canonicalize_action(tool, props, args).map_err(|e| format!("Invalid params: {tool}: {e}"))
}

/// The first argument `tool`'s schema lists as `required` that `args` leaves out (absent or
/// `null`). The caller reports it as a `usage_error` tool result, not a JSON-RPC error, so the
/// model gets `next_command` with the argument filled in.
pub(super) fn missing_required(
    tools: &Value,
    tool: &str,
    args: &Map<String, Value>,
) -> Option<String> {
    tools
        .as_array()?
        .iter()
        .find(|t| t["name"].as_str() == Some(tool))?["inputSchema"]["required"]
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .find(|req| args.get(*req).is_none_or(Value::is_null))
        .map(str::to_string)
}

/// Platform and distribution-method arguments (properties whose enum is the platform or method
/// list) accept the names and aliases `--platform` / `--method` accept and are rewritten to the
/// canonical name; an unknown name is rejected here, before the tool runs, instead of falling
/// back to a default.
fn canonicalize_platform_args(
    tool: &str,
    props: &Map<String, Value>,
    args: &mut Map<String, Value>,
) -> Result<(), String> {
    let platform_enum = Value::from(super::schema::PLATFORMS.to_vec());
    let method_enum = Value::from(super::schema::EXPORT_METHODS.to_vec());
    for (k, v) in args.iter_mut() {
        let Some(raw) = v.as_str() else {
            continue;
        };
        let canonical = if props[k.as_str()]["enum"] == platform_enum {
            xcloom_core::config::canonical_platform_name(raw).map_err(|e| e.to_string())
        } else if props[k.as_str()]["enum"] == method_enum {
            raw.parse::<xcloom_core::config::ExportMethod>()
                .map(|m| m.as_str().to_string())
                .map_err(|e| e.to_string())
        } else {
            continue;
        };
        match canonical {
            Ok(name) => *v = Value::String(name),
            Err(e) => return Err(format!("Invalid params: {tool}: `{k}`: {e}")),
        }
    }
    Ok(())
}

/// Actions a handler runs that its schema `enum` does not advertise: `(tool, action)`.
const UNLISTED_ACTIONS: &[(&str, &str)] = &[
    ("xcloom_feel", "build_sancov_rt"),
    ("xcloom_sandbox", "scenario"),
    ("xcloom_disk", "audit"),
];

/// Check `action` against the tool's schema `enum` before the tool runs. A value that matches
/// an enum value apart from case and `-`/`_` (`setup-script`, `Pbxproj`) is rewritten to it; an
/// empty string is left for the handler, which reads it as not given; anything else is an error
/// naming the valid values and the closest one. Before this check an unknown action reached the
/// handler and came back as a `runtime_error` pointing at `xcloom doctor`.
fn canonicalize_action(
    tool: &str,
    props: &Map<String, Value>,
    args: &mut Map<String, Value>,
) -> Result<(), String> {
    let Some(names) = props
        .get("action")
        .and_then(|p| p["enum"].as_array())
        .map(|e| e.iter().filter_map(Value::as_str).collect::<Vec<_>>())
        .filter(|n| !n.is_empty())
    else {
        return Ok(());
    };
    let Some(Value::String(given)) = args.get_mut("action") else {
        return Ok(());
    };
    let fold = |s: &str| s.trim().to_ascii_lowercase().replace('-', "_");
    let key = fold(given);
    if key.is_empty() || UNLISTED_ACTIONS.contains(&(tool, key.as_str())) {
        return Ok(());
    }
    if let Some(name) = names.iter().find(|n| fold(n) == key) {
        *given = (*name).to_string();
        return Ok(());
    }
    let hint = xcloom_core::suggest::closest_name(&key, names.iter().copied())
        .map(|s| format!(" (did you mean `{s}`?)"))
        .unwrap_or_default();
    Err(format!(
        "argument `action` has no value `{}`{hint}; valid values: {}",
        given.trim(),
        names.join(", ")
    ))
}

fn describe_value_for_key(key: &str, v: &Value) -> String {
    if crate::sensitive_args::is_sensitive_arg_key(key) {
        return match v {
            Value::String(_) => "a string".to_string(),
            Value::Bool(_) => "a boolean".to_string(),
            Value::Number(_) => "a number".to_string(),
            Value::Array(_) => "an array".to_string(),
            Value::Object(_) => "an object".to_string(),
            Value::Null => "null".to_string(),
        };
    }
    describe_value(v)
}

/// Why `v` does not have the schema `type` of property `key` (array items included), if it
/// does not. `null` counts as not given. A wrong type is an error, never a default: tool code
/// reads values with `as_bool()` and friends, so `"dry_run": "true"` would otherwise read as
/// `false` and run the real upload.
fn type_error(key: &str, v: &Value, prop: &Value) -> Option<String> {
    if v.is_null() {
        return None;
    }
    if let Some(branches) = prop["anyOf"].as_array() {
        if branches.iter().any(|b| type_error(key, v, b).is_none()) {
            return None;
        }
        if v.is_array() {
            for branch in branches {
                if branch["type"].as_str() == Some("array")
                    && let Some(err) = type_error(key, v, branch)
                {
                    return Some(err);
                }
            }
        }
        let mut expected: Vec<&str> = Vec::new();
        for branch in branches {
            match &branch["type"] {
                Value::String(t) => {
                    if !expected.contains(&t.as_str()) {
                        expected.push(t.as_str());
                    }
                }
                Value::Array(ts) => {
                    for t in ts.iter().filter_map(Value::as_str) {
                        if !expected.contains(&t) {
                            expected.push(t);
                        }
                    }
                }
                _ => {}
            }
        }
        if expected.is_empty() {
            return None;
        }
        let phrases: Vec<&str> = expected.iter().map(|t| type_phrase(t)).collect();
        return Some(format!(
            "argument `{key}` must be {}, got {}",
            phrases.join(" or "),
            describe_value_for_key(key, v)
        ));
    }
    // `type` is one JSON type or a list of them (a property shared by two actions).
    let expected: Vec<&str> = match &prop["type"] {
        Value::String(t) => vec![t.as_str()],
        Value::Array(ts) => ts.iter().filter_map(Value::as_str).collect(),
        _ => return None,
    };
    if !expected.iter().any(|t| has_json_type(v, t)) {
        let phrases: Vec<&str> = expected.iter().map(|t| type_phrase(t)).collect();
        return Some(format!(
            "argument `{key}` must be {}, got {}",
            phrases.join(" or "),
            describe_value_for_key(key, v)
        ));
    }
    let item_type = prop["items"]["type"].as_str()?;
    let (i, bad) = v
        .as_array()?
        .iter()
        .enumerate()
        .find(|(_, item)| !has_json_type(item, item_type))?;
    Some(format!(
        "argument `{key}` must be an array of {}s, but item {i} is {}",
        item_type,
        describe_value_for_key(key, bad)
    ))
}

fn has_json_type(v: &Value, expected: &str) -> bool {
    match expected {
        "string" => v.is_string(),
        "boolean" => v.is_boolean(),
        "integer" => v.is_i64() || v.is_u64(),
        "number" => v.is_number(),
        "array" => v.is_array(),
        "object" => v.is_object(),
        _ => true,
    }
}

fn type_phrase(expected: &str) -> &str {
    match expected {
        "boolean" => "a boolean (true or false, not a string)",
        "integer" => "an integer",
        "number" => "a number",
        "array" => "an array",
        "object" => "an object",
        _ => "a string",
    }
}

fn describe_value(v: &Value) -> String {
    let text = v.to_string();
    let short: String = text.chars().take(40).collect();
    let kind = match v {
        Value::String(_) => "the string",
        Value::Bool(_) => "the boolean",
        Value::Number(_) => "the number",
        Value::Array(_) => "an array",
        Value::Object(_) => "an object",
        Value::Null => "null",
    };
    if matches!(v, Value::Array(_) | Value::Object(_)) {
        kind.to_string()
    } else {
        format!("{kind} {short}")
    }
}

#[cfg(test)]
#[path = "args_tests.rs"]
mod tests;
