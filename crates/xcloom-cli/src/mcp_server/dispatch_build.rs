//! MCP handlers for build, TestFlight, cloud status, provisioning, signing, Linux cross-build,
//! preflight, CAS GC, and async delegation wrappers.

use super::registry::{
    non_empty_str, opt_path, opt_trimmed_path, str_vec, trimmed_str, McpToolFuture,
};
use super::{cli_subcommands_list, mcp_tool_names_list};
use crate::{run_build_flow, with_optional_tunnel, BuildArgs};
use anyhow::{bail, Result};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;
use xcloom_asc::{AscCredentials, AscUploadClient};
use xcloom_core::config::ClientConfig;
#[cfg(feature = "linux-cross")]
use xcloom_linux::{build_ios_project_headless, LinuxIosBuildOptions};
use xcloom_sign::{load_entitlements_plist_file, verify_signature_pure, SignSettings};

/// Build `BuildArgs` from MCP `xcloom_build` / `xcloom_testflight` JSON arguments with strict
/// type and paired-credential (`cert` + `key`) checks.
pub(crate) fn build_args_from_mcp(args_obj: &Value) -> Result<BuildArgs> {
    let opt_string = |key: &str| -> Result<Option<String>> {
        match args_obj.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => bail!("xcloom_build: argument `{key}` must be a string"),
        }
    };
    let opt_non_empty_path = |key: &str| -> Result<Option<PathBuf>> {
        Ok(opt_string(key)?
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from))
    };
    let opt_bool = |key: &str| -> Result<Option<bool>> {
        match args_obj.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Bool(b)) => Ok(Some(*b)),
            Some(_) => bail!("xcloom_build: argument `{key}` must be a boolean"),
        }
    };

    let groups: Vec<String> = match args_obj.get("groups") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let Some(s) = item.as_str() else {
                    bail!("xcloom_build: argument `groups` array elements must be strings");
                };
                out.push(s.to_string());
            }
            out
        }
        Some(_) => bail!("xcloom_build: argument `groups` must be an array of strings"),
    };

    let repo_dir_explicit = opt_string("repo_dir")?
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let resolve_mcp_path = |raw: Option<PathBuf>| -> Option<PathBuf> {
        raw.map(|p| {
            if p.is_relative() {
                if let Some(ref rd) = repo_dir_explicit {
                    PathBuf::from(rd).join(&p)
                } else {
                    p
                }
            } else {
                p
            }
        })
    };

    let cert = resolve_mcp_path(opt_non_empty_path("cert")?);
    let key = resolve_mcp_path(opt_non_empty_path("key")?);
    if cert.is_some() != key.is_some() {
        bail!(
            "XCLOOM-DIRECT-SIGNING: `cert` and `key` must both be provided together (needs both a certificate and its private key)"
        );
    }

    let p12 = resolve_mcp_path(opt_non_empty_path("p12")?);
    let p12_password = opt_string("p12_password")?.filter(|s| !s.is_empty());
    let p12_password_env_opt = opt_string("p12_password_env")?
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let p12_password_env_explicit = p12_password_env_opt.is_some();
    if p12.is_none() && (p12_password.is_some() || p12_password_env_explicit) {
        bail!(
            "XCLOOM-DIRECT-SIGNING: `p12_password` / `p12_password_env` requires `p12` to be provided"
        );
    }
    let p12_password_env =
        p12_password_env_opt.unwrap_or_else(|| "XCLOOM_P12_PASSWORD".to_string());
    let profile = resolve_mcp_path(opt_non_empty_path("profile")?);
    let chain = resolve_mcp_path(opt_non_empty_path("chain")?);
    let cloned_source_packages_dir =
        resolve_mcp_path(opt_non_empty_path("cloned_source_packages_dir")?);
    let fallback_config = resolve_mcp_path(opt_non_empty_path("fallback_config")?);
    let archive_out = resolve_mcp_path(opt_non_empty_path("archive_out")?);
    let products_dir = resolve_mcp_path(opt_non_empty_path("products_dir")?);
    let extension_profile: Vec<PathBuf> = match args_obj.get("extension_profile") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let Some(s) = item.as_str() else {
                    bail!(
                        "xcloom_build: argument `extension_profile` array elements must be strings"
                    );
                };
                if let Some(p) = resolve_mcp_path(Some(PathBuf::from(s.trim())))
                    .filter(|p| !p.as_os_str().is_empty())
                {
                    out.push(p);
                }
            }
            out
        }
        Some(_) => bail!("xcloom_build: argument `extension_profile` must be an array of strings"),
    };
    let workspace_root = resolve_mcp_path(opt_non_empty_path("workspace_root")?);
    let out = resolve_mcp_path(opt_non_empty_path("out")?)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let engine = opt_string("engine")?
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    Ok(BuildArgs {
        repo: repo_dir_explicit.unwrap_or_else(|| ".".to_string()),
        git_ref: opt_string("ref")?.unwrap_or_else(|| "HEAD".to_string()),
        scheme: opt_string("scheme")?.unwrap_or_default(),
        platform: opt_string("platform")?.unwrap_or_default(),
        xcode: opt_string("xcode")?.unwrap_or_default(),
        team_id: opt_string("team_id")?.unwrap_or_default(),
        local: opt_bool("local")?.unwrap_or(false),
        dirty: opt_bool("dirty")?.unwrap_or(false),
        require_clean: opt_bool("require_clean")?.unwrap_or(false),
        wait: opt_bool("wait")?.unwrap_or(false),
        changelog: opt_string("changelog")?.unwrap_or_default(),
        groups,
        uses_non_exempt_encryption: opt_bool("uses_non_exempt_encryption")?,
        submit_beta_review: opt_bool("submit_beta_review")?.unwrap_or(false),
        dry_run: opt_bool("dry_run")?.unwrap_or(false),
        allow_asc_writes: opt_bool("allow_asc_writes")?.unwrap_or(false),
        configuration: opt_string("configuration")?.unwrap_or_default(),
        workspace_root,
        explain_cache: opt_bool("explain_cache")?.unwrap_or(false),
        no_warm_slots: opt_bool("no_warm_slots")?.unwrap_or(false),
        engine,
        p12,
        p12_password_env,
        p12_password_env_explicit,
        p12_password,
        profile,
        cert,
        key,
        chain,
        extension_profile,
        adhoc_inspect: opt_bool("adhoc_inspect")?.unwrap_or(false),
        hot_ready: opt_bool("hot_ready")?.unwrap_or(false),
        untrusted_pr: opt_bool("untrusted_pr")?.unwrap_or(false),
        cloned_source_packages_dir,
        out,
        fallback_config,
        locked_packages: opt_bool("locked_packages")?.unwrap_or(false),
        remote_cas: opt_string("remote_cas")?.filter(|s| !s.trim().is_empty()),
        remote_cas_read_only: opt_bool("remote_cas_read_only")?.unwrap_or(false),
        remote_cas_required: opt_bool("remote_cas_required")?.unwrap_or(false),
        archive_out,
        products_dir,
        overwrite: opt_bool("overwrite")?.unwrap_or(false),
        build_number: opt_string("build_number")?.unwrap_or_default(),
        xcode_archive: opt_bool("xcode_archive")?.unwrap_or(false),
        xcode_export: opt_bool("xcode_export")?.unwrap_or(false),
        no_upload_symbols: opt_bool("no_upload_symbols")?.unwrap_or(false),
        auto_bump_closed_train: opt_bool("auto_bump_closed_train")?.unwrap_or(false),
        fresh_vm: opt_bool("fresh_vm")?.unwrap_or(false),
        json: true,
        ..Default::default()
    })
}

#[cfg(feature = "linux-cross")]
pub(crate) fn linux_build_options_from_mcp(args_obj: &Value) -> Result<LinuxIosBuildOptions> {
    let opt_str = |key: &str| trimmed_str(&args_obj[key]).map(String::from);
    let opt_path = |key: &str| opt_str(key).map(PathBuf::from);
    let repo_p = opt_path("repo_dir").unwrap_or_else(|| PathBuf::from("."));
    let out_p = opt_path("output_ipa").unwrap_or_else(|| PathBuf::from("./App.ipa"));
    let p12 = opt_path("p12");
    let cert = opt_path("cert");
    let key = opt_path("key");
    let chain = opt_path("chain");
    let p12_password_env =
        opt_str("p12_password_env").unwrap_or_else(|| "XCLOOM_P12_PASSWORD".to_string());
    let material = crate::sign_asc_cli::signing_material_from_inputs(
        p12.as_deref(),
        cert.as_deref(),
        key.as_deref(),
        &p12_password_env,
        chain.as_deref(),
    )?;
    let mut lopts = LinuxIosBuildOptions::new(&repo_p, &out_p);
    lopts.iphoneos_sdk_path = opt_path("sdk_path");
    lopts.swift_sdk_id = opt_str("swift_sdk");
    lopts.scheme_or_target = opt_str("scheme");
    if let Some(cfg) = opt_str("configuration") {
        lopts.configuration = cfg;
    }
    lopts.ios_deployment_target = opt_str("deployment_target");
    lopts.bundle_id_override = opt_str("bundle_id");
    lopts.marketing_version_override = opt_str("short_version");
    lopts.build_number_override = opt_str("build_number");
    lopts.work_dir = opt_path("work_dir");
    lopts.object_cache_dir = opt_path("object_cache_dir");
    lopts.profile_path = opt_path("profile");
    lopts.entitlements_path = opt_path("entitlements");
    lopts.team_id = args_obj["team_id"].as_str().unwrap_or("").to_string();
    lopts.signing_material = material;
    lopts.allow_untrusted_plugins = !args_obj["untrusted"].as_bool().unwrap_or(false);
    lopts.sandbox_mode = args_obj["sandbox"].as_str().unwrap_or("auto").parse()?;
    let allow = str_vec(&args_obj["allow_unsupported"]);
    lopts.allow_unsupported = xcloom_linux::parse_allow_unsupported(&allow)?;
    Ok(lopts)
}

async fn run_build_or_testflight(args_obj: Value, testflight: bool) -> Result<String> {
    let mode = if testflight { "testflight" } else { "build" };
    let mut bargs = build_args_from_mcp(&args_obj)?;
    // `xcloom_testflight` has no `dirty` property (the schema check rejects it with -32602);
    // an agent ships only committed sources even if that check is bypassed.
    if testflight {
        bargs.dirty = false;
        bargs.hot_ready = false;
    }
    let mut r = run_build_flow(&bargs, mode).await?;
    if bargs.explain_cache
        && let Some(cache_rep) = r.get("cache_report").filter(|v| !v.is_null()).cloned()
    {
        let summary = xcloom_worker::cache_explain::format_human(&cache_rep);
        if let Some(obj) = r.as_object_mut() {
            obj.insert("explain_cache_summary".to_string(), json!(summary));
        }
    }
    Ok(serde_json::to_string_pretty(&r)?)
}

pub(super) fn handle_build(args_obj: Value) -> McpToolFuture {
    Box::pin(async move {
        if args_obj["action"]
            .as_str()
            .is_some_and(|a| a.trim().eq_ignore_ascii_case("bisect"))
        {
            let mut opts: crate::bisect_cli::BisectOptions =
                serde_json::from_value(args_obj.clone())?;
            opts.json = true;
            let b_before = args_obj["build_before_cmd"].as_bool().unwrap_or(false);
            let rep = crate::bisect_cli::execute_bisect(&opts, b_before).await?;
            return Ok(serde_json::to_string_pretty(&rep)?);
        }
        run_build_or_testflight(args_obj, false).await
    })
}

pub(super) fn handle_testflight(args_obj: Value) -> McpToolFuture {
    Box::pin(run_build_or_testflight(args_obj, true))
}

pub(super) fn handle_status(args_obj: Value) -> McpToolFuture {
    Box::pin(async move {
        let bid = args_obj["build_id"].as_str().unwrap_or("").trim();
        let cancel = args_obj["cancel"].as_bool().unwrap_or(false);
        let retry = args_obj["retry"].as_bool().unwrap_or(false);
        let reason = args_obj["reason"].as_str().unwrap_or("");
        let context = trimmed_str(&args_obj["context"]);
        let slot = args_obj["slot"].as_str().unwrap_or("").trim();
        if cancel && retry {
            bail!("xcloom_status: `cancel` and `retry` cannot both be true");
        }
        if (cancel || retry) && bid.is_empty() {
            bail!("xcloom_status: `cancel` and `retry` require `build_id`");
        }
        if !bid.is_empty() {
            crate::cluster_cli::validate_remote_path_id("build_id", bid)?;
            crate::cluster_cli::validate_build_id(bid)?;
        }
        let ccfg = ClientConfig::load();
        let (url, tok, ssh) =
            ccfg.resolve_auth_with_context(context, "", "", "", slot, "", false)?;
        let (active, _tun) = with_optional_tunnel(&url, &ssh)?;
        let http = xcloom_core::http_client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .build()?;
        if cancel {
            let v =
                crate::build_flow::cancel_remote_build(&http, &active, &tok, bid, reason).await?;
            return Ok(serde_json::to_string_pretty(&v)?);
        }
        let (ep, resp) = if retry {
            let ep = format!("{active}/v1/builds/{bid}/retry");
            let resp = http.post(&ep).bearer_auth(&tok).send().await?;
            (ep, resp)
        } else {
            let ep = if bid.is_empty() {
                format!("{active}/health")
            } else {
                format!("{active}/v1/builds/{bid}")
            };
            let resp = http.get(&ep).bearer_auth(&tok).send().await?;
            (ep, resp)
        };
        let st = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !st.is_success() {
            let detail = serde_json::from_str::<Value>(&text)
                .ok()
                .and_then(|v| v.get("detail").cloned().or_else(|| v.get("error").cloned()))
                .map(|d| {
                    d.as_str()
                        .map(str::to_string)
                        .unwrap_or_else(|| d.to_string())
                })
                .unwrap_or_else(|| text.trim().to_string());
            bail!("xcloom_status failed (HTTP {st}): {detail}");
        }
        let mut v: Value = serde_json::from_str(&text)
            .map_err(|e| anyhow::anyhow!("xcloom_status: invalid JSON from {ep}: {e}"))?;
        if !retry && !bid.is_empty() {
            crate::cluster_cli::normalize_status_build_json(&mut v);
        }
        Ok(serde_json::to_string_pretty(&v)?)
    })
}

pub(super) fn handle_provision(args_obj: Value) -> McpToolFuture {
    Box::pin(async move {
        let mut ent_specs = Vec::new();
        if let Some(ent_map) = args_obj["entitlements"].as_object() {
            for (k, v) in ent_map {
                if let Some(ps) = non_empty_str(v) {
                    ent_specs.push(format!("{k}={ps}"));
                }
            }
        } else if let Some(ps) = non_empty_str(&args_obj["entitlements"]) {
            ent_specs.push(ps.to_string());
        }
        let resolved = crate::sign_asc_cli::resolve_provision_inputs(
            crate::sign_asc_cli::ProvisionInputParams {
                bundle_ids: str_vec(&args_obj["bundle_ids"]),
                dev_for: opt_trimmed_path(&args_obj["dev_for"]),
                scheme: trimmed_str(&args_obj["scheme"]).map(String::from),
                bundle_id_suffix: trimmed_str(&args_obj["bundle_id_suffix"]).map(String::from),
                profile_type: trimmed_str(&args_obj["profile_type"]).map(String::from),
                cert_type: args_obj["cert_type"].as_str().map(String::from),
                team_id: args_obj["team_id"].as_str().map(String::from),
                devices: str_vec(&args_obj["devices"]),
                entitlements: ent_specs,
                revoke_expired: args_obj["revoke_expired"].as_bool().unwrap_or(false),
                revoke_certificates: str_vec(&args_obj["revoke_certificate_ids"]),
                keys: opt_path(&args_obj["key"]).into_iter().collect(),
                p12s: opt_path(&args_obj["p12"]).into_iter().collect(),
                p12_password: args_obj["p12_password"].as_str().map(String::from),
                p12_password_env: trimmed_str(&args_obj["p12_password_env"])
                    .unwrap_or("XCLOOM_P12_PASSWORD")
                    .to_string(),
                cache_dir: opt_path(&args_obj["cache_dir"]),
                force_refresh: args_obj["force_refresh"].as_bool().unwrap_or(false),
                has_asc_api_credentials: true,
                is_mcp: true,
            },
        )?;
        let creds = AscCredentials::discover_local().ok_or_else(|| {
            crate::sign_asc_cli::missing_asc_credentials_error(resolved.dev_discovery.as_ref())
        })?;
        let client = AscUploadClient::new(creds, None, 4)?;
        if args_obj["dry_run"].as_bool().unwrap_or(false) {
            let mut plan = client.plan_signing_assets(&resolved.prov_opts).await?;
            if let Some(ref disc) = resolved.dev_discovery {
                plan.warnings.extend(disc.warnings.iter().cloned());
            }
            plan.dev_discovery = resolved.dev_discovery;
            plan.manual_checklist = resolved.manual_checklist;
            return Ok(serde_json::to_string_pretty(&plan)?);
        }
        let mut assets = client
            .ensure_signing_assets_with_options(&resolved.prov_opts)
            .await?;
        if let Some(ref disc) = resolved.dev_discovery {
            assets.warnings.extend(disc.warnings.iter().cloned());
        }
        assets.dev_discovery = resolved.dev_discovery;
        assets.manual_checklist = resolved.manual_checklist;
        Ok(serde_json::to_string_pretty(&assets)?)
    })
}

pub(super) fn handle_linux_build(args_obj: &Value) -> Result<String> {
    #[cfg(feature = "linux-cross")]
    {
        let lopts = linux_build_options_from_mcp(args_obj)?;
        let res = build_ios_project_headless(&lopts)?;
        Ok(serde_json::to_string_pretty(&res)?)
    }
    #[cfg(not(feature = "linux-cross"))]
    {
        let _ = args_obj;
        bail!(
            "MCP tool `xcloom_linux_build` is unavailable (built without the `linux-cross` feature)"
        )
    }
}

pub(super) fn handle_sign(args_obj: &Value) -> Result<String> {
    let action = args_obj["action"].as_str().unwrap_or("sign");
    match action {
        "list-keychain" => {
            let opts: crate::args::SignListKeychainOptions =
                serde_json::from_value(args_obj.clone())?;
            let rep = crate::sign_asc_cli::execute_sign_list_keychain(&opts)?;
            return Ok(serde_json::to_string_pretty(&rep)?);
        }
        "import-keychain" => {
            let opts: crate::args::SignImportKeychainOptions =
                serde_json::from_value(args_obj.clone())?;
            let rep = crate::sign_asc_cli::execute_sign_import_keychain(&opts, false)?;
            return Ok(serde_json::to_string_pretty(&rep)?);
        }
        "sign" | "verify" => {}
        other => bail!("unknown xcloom_sign action: {other}"),
    }
    let target_raw = args_obj["target"].as_str().unwrap_or("").trim();
    if target_raw.is_empty() {
        bail!("xcloom_sign requires `target` for action '{action}'");
    }
    let target = PathBuf::from(target_raw);
    if action == "verify" || args_obj["verify_only"].as_bool().unwrap_or(false) {
        let vr = verify_signature_pure(&target)?;
        return Ok(serde_json::to_string_pretty(&vr)?);
    }
    let p12_password_env = match args_obj.get("p12_password_env") {
        None | Some(Value::Null) => "XCLOOM_P12_PASSWORD",
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                "XCLOOM_P12_PASSWORD"
            } else {
                trimmed
            }
        }
        Some(_) => bail!("xcloom_sign: argument `p12_password_env` must be a string"),
    };
    let mat = crate::sign_asc_cli::signing_material_from_inputs(
        trimmed_str(&args_obj["p12"]).map(Path::new),
        trimmed_str(&args_obj["cert"]).map(Path::new),
        trimmed_str(&args_obj["key"]).map(Path::new),
        p12_password_env,
        trimmed_str(&args_obj["chain"]).map(Path::new),
    )?;
    let mut ent_map = BTreeMap::new();
    if let Some(ep) = non_empty_str(&args_obj["entitlements"]) {
        ent_map.insert(target.clone(), load_entitlements_plist_file(Path::new(ep))?);
    }
    let team = mat.resolve_team_id(args_obj["team_id"].as_str().unwrap_or(""))?;
    let hardened = args_obj["hardened_runtime"].as_bool().unwrap_or(false);
    let n = xcloom_sign::sign_app_tree_preserving_entitlements(
        &target,
        &team,
        &ent_map,
        &mat,
        &SignSettings {
            hardened_runtime: hardened,
            runtime_version_packed: None,
        },
    )?
    .signed_items;
    let vr = verify_signature_pure(&target)?;
    Ok(serde_json::to_string_pretty(&json!({
        "signed_items": n,
        "verified": vr,
    }))?)
}

pub(super) fn handle_preflight(args_obj: &Value) -> Result<String> {
    let target_s = trimmed_str(&args_obj["target"])
        .ok_or_else(|| anyhow::anyhow!("xcloom_preflight requires `target`"))?;
    let method = trimmed_str(&args_obj["method"]);
    let rep = crate::devux::preflight_artifact_with_options(
        Path::new(target_s),
        method.unwrap_or("app-store"),
        crate::devux::PreflightOptions {
            simulator_precheck: args_obj["simulator_precheck"].as_bool().unwrap_or(false),
            auto_simulator_precheck: method.is_none(),
        },
    )?;
    Ok(serde_json::to_string_pretty(&rep)?)
}

pub(super) fn handle_cas_gc(args_obj: &Value) -> Result<String> {
    let l1_dir = args_obj["l1_dir"].as_str().unwrap_or("");
    let max_gb = args_obj["max_gb"].as_f64().unwrap_or(20.0);
    let max_bytes = args_obj["max_bytes"].as_u64();
    let max_age = args_obj["max_age_days"].as_u64().unwrap_or(30);
    let res = crate::cluster_cli::execute_cas_gc(l1_dir, max_gb, max_bytes, max_age)?;
    Ok(serde_json::to_string_pretty(&res.status_document()?)?)
}

pub(super) fn handle_skill(args_obj: &Value) -> Result<String> {
    let cli_subs = cli_subcommands_list();
    let mcp_names = mcp_tool_names_list();
    crate::edge_cli::run_mcp_skill(args_obj, &cli_subs, &mcp_names)
}

pub(super) fn handle_test(args_obj: Value) -> McpToolFuture<super::registry::WithRuns<String>> {
    Box::pin(async move {
        let test_args = crate::test_extras_cli::test_args_from_mcp(&args_obj)?;
        let rep = Box::pin(crate::devux::execute_test_suite(&test_args)).await?;
        let text = serde_json::to_string_pretty(&rep.to_json_document()?)?;
        Ok((text, rep.retained_runs))
    })
}

pub(super) fn handle_hot(args_obj: Value) -> McpToolFuture {
    Box::pin(async move { crate::hot_reload_cli::run_mcp_hot(&args_obj).await })
}

pub(super) fn handle_canvas(args_obj: Value) -> McpToolFuture {
    Box::pin(async move { crate::canvas_cli::run_mcp_canvas_async(args_obj).await })
}

pub(super) fn handle_ota(args_obj: Value) -> McpToolFuture {
    Box::pin(async move { crate::edge_cli::run_mcp_ota(&args_obj).await })
}

pub(super) fn handle_tunnel(args_obj: Value) -> McpToolFuture {
    Box::pin(async move { crate::edge_cli::run_mcp_tunnel(&args_obj).await })
}

pub(super) fn handle_verify(args_obj: Value) -> McpToolFuture {
    Box::pin(async move {
        if args_obj["action"].as_str() == Some("pr") {
            Box::pin(crate::verify_pr::run_mcp_verify_pr(&args_obj)).await
        } else {
            crate::edge_cli::run_mcp_verify(&args_obj)
        }
    })
}

pub(super) fn handle_repro(args_obj: Value) -> McpToolFuture {
    Box::pin(async move { crate::repro_cli::run_mcp_repro_async(&args_obj).await })
}

pub(super) fn handle_branch(args_obj: Value) -> McpToolFuture {
    Box::pin(async move { crate::branches_cli::run_mcp_branch_async(&args_obj).await })
}

pub(super) fn handle_sandbox(args_obj: Value) -> McpToolFuture {
    Box::pin(async move { crate::sandbox_cli::run_mcp_sandbox(&args_obj).await })
}

pub(super) fn handle_frameworks(args_obj: Value) -> McpToolFuture {
    Box::pin(async move { crate::frameworks_cli::run_mcp_frameworks(&args_obj).await })
}

pub(super) fn handle_explain(args_obj: Value) -> McpToolFuture {
    Box::pin(async move { crate::explain_cli::run_mcp_explain_async(&args_obj).await })
}
