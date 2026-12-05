//! Strict readers for MCP tool arguments: a missing or `null` argument is "not given", a value
//! of the wrong JSON type is an error naming the tool and the argument.

use anyhow::{bail, Result};
use serde_json::Value;
use std::path::PathBuf;

pub(crate) fn parse_opt_str(args_obj: &Value, tool: &str, key: &str) -> Result<Option<String>> {
    match args_obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let t = s.trim();
            Ok((!t.is_empty()).then(|| t.to_string()))
        }
        Some(_) => bail!("{tool}: argument `{key}` must be a string"),
    }
}

pub(crate) fn parse_opt_bool(args_obj: &Value, tool: &str, key: &str) -> Result<Option<bool>> {
    match args_obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => bail!("{tool}: argument `{key}` must be a boolean"),
    }
}

pub(crate) fn parse_opt_usize(args_obj: &Value, tool: &str, key: &str) -> Result<Option<usize>> {
    match args_obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|v| usize::try_from(v).ok())
            .map(Some)
            .ok_or_else(|| {
                anyhow::anyhow!("{tool}: argument `{key}` must be a non-negative integer")
            }),
        Some(_) => bail!("{tool}: argument `{key}` must be a non-negative integer"),
    }
}

pub(crate) fn parse_opt_string_vec(args_obj: &Value, tool: &str, key: &str) -> Result<Vec<String>> {
    match args_obj.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(s)) => {
            let t = s.trim();
            Ok(if t.is_empty() {
                Vec::new()
            } else {
                vec![t.to_string()]
            })
        }
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let Some(s) = item.as_str() else {
                    bail!("{tool}: argument `{key}` entries must be strings");
                };
                let t = s.trim();
                if !t.is_empty() {
                    out.push(t.to_string());
                }
            }
            Ok(out)
        }
        Some(_) => bail!("{tool}: argument `{key}` must be a string or array of strings"),
    }
}

pub(crate) fn parse_opt_path(args_obj: &Value, tool: &str, key: &str) -> Result<Option<PathBuf>> {
    Ok(parse_opt_str(args_obj, tool, key)?.map(PathBuf::from))
}

pub(crate) fn parse_flag(args_obj: &Value, tool: &str, key: &str) -> Result<bool> {
    Ok(parse_opt_bool(args_obj, tool, key)?.unwrap_or(false))
}
