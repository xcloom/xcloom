//! MCP handlers for asset and binary analysis tools (`xcloom_car`, `xcloom_order_profile`,
//! `xcloom_symbolicate`).

use super::registry::{non_empty_str, opt_path, opt_trimmed_path, trimmed_str};
use crate::{car_compile_json, execute_order_profile_value};
use anyhow::{bail, Result};
use serde_json::Value;
use std::path::{Path, PathBuf};
use xcloom_car::{compile_xcassets_multi_with_policy, inspect_car, CompileXcassetsOptions};

pub(super) fn handle_car(args_obj: &Value) -> Result<String> {
    let act = args_obj["action"].as_str().unwrap_or("inspect");
    match act {
        "compile" => {
            let catalogs: Vec<PathBuf> = args_obj["xcassets"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(PathBuf::from))
                        .collect()
                })
                .unwrap_or_default();
            if catalogs.is_empty() {
                bail!("xcloom_car compile requires non-empty `xcassets` array");
            }
            let out_dir = PathBuf::from(args_obj["out_dir"].as_str().unwrap_or("."));
            let res = compile_xcassets_multi_with_policy(
                &catalogs,
                &out_dir,
                &CompileXcassetsOptions {
                    platform: args_obj["platform"].as_str().unwrap_or("ios").to_string(),
                    minimum_deployment_target: args_obj["min_deployment_target"]
                        .as_str()
                        .unwrap_or("17.0")
                        .to_string(),
                    app_icon_name: non_empty_str(&args_obj["app_icon"]).map(String::from),
                },
                args_obj["allow_unsupported"].as_bool().unwrap_or(false),
            )?;
            Ok(serde_json::to_string_pretty(&car_compile_json(&res))?)
        }
        "inspect" => {
            let cp = args_obj["car_path"].as_str().unwrap_or("");
            let rep = inspect_car(Path::new(cp))?;
            Ok(serde_json::to_string_pretty(&rep)?)
        }
        other => bail!("unknown xcloom_car action: {other}"),
    }
}

pub(super) fn handle_order_profile(args_obj: &Value) -> Result<String> {
    let verify = args_obj["verify"].as_bool().unwrap_or(false);
    let binary_opt = opt_path(&args_obj["binary"]);
    let app_opt = opt_path(&args_obj["app"]);
    let ordered_app_opt = opt_path(&args_obj["ordered_app"]);
    let linkmap_opt = opt_path(&args_obj["linkmap"]);
    let order_file_opt = opt_path(&args_obj["order_file"]);
    let out_opt = opt_path(&args_obj["out"]);
    let out_md_opt = opt_path(&args_obj["out_md"]);
    let trace_opt = opt_path(&args_obj["trace_offsets"]);
    let emit_probe_opt = opt_path(&args_obj["emit_probe"]);
    let print_flags = args_obj["print_flags"].as_bool().unwrap_or(false);
    let sample_opt = non_empty_str(&args_obj["sample"]).map(String::from);
    let sample_file_opt = opt_path(&args_obj["sample_file"]);

    if verify {
        let req = crate::tools_cli::OrderVerifyCliRequest {
            app: app_opt.or(binary_opt),
            ordered_app: ordered_app_opt,
            order_file: order_file_opt.or(out_opt),
            linkmap: linkmap_opt,
            rounds: args_obj["rounds"].as_u64().unwrap_or(4).max(1) as usize,
            udid: trimmed_str(&args_obj["udid"]).map(String::from),
            out_md: out_md_opt,
        };
        let (v, _) = crate::tools_cli::execute_order_verify_value(&req)?;
        return Ok(serde_json::to_string_pretty(&v)?);
    }

    let has_profile_op = emit_probe_opt.is_some()
        || print_flags
        || trace_opt.is_some()
        || sample_opt.is_some()
        || sample_file_opt.is_some();
    if !has_profile_op && let Some(ref lm_path) = linkmap_opt {
        let (v, _) = crate::tools_cli::execute_linkmap_leaderboard_value(
            lm_path,
            order_file_opt.as_deref(),
            app_opt.as_deref().or(binary_opt.as_deref()),
            out_md_opt.as_deref(),
        )?;
        return Ok(serde_json::to_string_pretty(&v)?);
    }

    let mut v = execute_order_profile_value(
        binary_opt.clone().or(app_opt.clone()),
        trace_opt,
        emit_probe_opt,
        print_flags,
        sample_opt,
        sample_file_opt,
        args_obj["duration_secs"].as_f64().unwrap_or(2.0),
        out_opt.clone(),
    )?;
    if let Some(ref lm_path) = linkmap_opt {
        let (lm_val, _) = crate::tools_cli::execute_linkmap_leaderboard_value(
            lm_path,
            order_file_opt.as_deref().or(out_opt.as_deref()),
            binary_opt.as_deref().or(app_opt.as_deref()),
            out_md_opt.as_deref(),
        )?;
        if let Some(obj) = v.as_object_mut() {
            obj.insert(
                "linkmap_analysis".to_string(),
                lm_val["linkmap_analysis"].clone(),
            );
            obj.insert(
                "package_leaderboard".to_string(),
                lm_val["package_leaderboard"].clone(),
            );
        }
    }
    Ok(serde_json::to_string_pretty(&v)?)
}

pub(super) fn handle_symbolicate(args_obj: &Value) -> Result<String> {
    let dsym_opt = opt_trimmed_path(&args_obj["dsym"]);
    if let Some(cf) = non_empty_str(&args_obj["crash_file"]) {
        let search_roots: Vec<PathBuf> = args_obj["search_roots"]
            .as_array()
            .map(|a| a.iter().filter_map(opt_trimmed_path).collect())
            .unwrap_or_default();
        let sym = crate::tools_cli::symbolicate_crash_with_auto_dsym(
            Path::new(cf),
            dsym_opt.as_deref(),
            &search_roots,
        )?;
        let failure = sym.explicit_dsym_failure(dsym_opt.as_deref());
        let doc = crate::output::json_status_document(
            serde_json::to_value(&sym)?,
            failure
                .as_deref()
                .map(|m| (crate::tools_cli::DSYM_MISMATCH_CODE, m)),
        );
        Ok(serde_json::to_string_pretty(&doc)?)
    } else {
        let dsym_p = dsym_opt.ok_or_else(|| {
            anyhow::anyhow!(
                "xcloom_symbolicate requires `dsym` when symbolicating raw `address`/`addresses` (omit `dsym` only with `crash_file` for UUID auto-discovery)"
            )
        })?;
        let addrs: Vec<String> = args_obj["address"]
            .as_str()
            .into_iter()
            .chain(
                args_obj["addresses"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str),
            )
            .map(String::from)
            .collect();
        if addrs.is_empty() {
            bail!("xcloom_symbolicate needs `crash_file`, `address` or `addresses`");
        }
        let res = crate::tools_cli::symbolicate_addresses(
            &dsym_p,
            &addrs,
            args_obj["load_address"].as_str().unwrap_or("0x100000000"),
            None,
        )?;
        Ok(serde_json::to_string_pretty(&res.document)?)
    }
}
