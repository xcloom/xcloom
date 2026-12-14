//! PostToolUse `--hook` stdin filtering and single-call hot-reload pipeline execution.

use super::direct_index::resolve_active_direct_hot_work_dir_for_platform;
use super::fallback::{
    deliver_ios_device_patch, resolve_hot_signing_material, run_fallback_incremental_rebuild,
    zero_rebound_diagnostic, FallbackRebuildCtx,
};
use super::hot_session::{load_hot_session_state, renew_kept_run_simulator, HotSessionState};
use super::loopback::{
    capture_screenshot_and_visible_text, resolve_loopback_token, send_loopback_reload_with_token,
};
use super::{
    format_non_hot_ready_message, is_device_platform, round_ms, HotReloadRequest,
    HotReloadResponse, DEFAULT_HOT_AGENT_PORT,
};
use crate::devux;
use anyhow::{Context, Result};
use serde_json::Value;
use std::io::IsTerminal;
#[cfg(not(unix))]
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Instant;
use xcloom_core::config::XCLoomRepoConfig;
use xcloom_core::diagnostics::{parse_xcode_diagnostics, CompilerDiagnostic};
use xcloom_direct::{build_direct_hot_dylib, DirectHotPatchOptions, DirectHotPatchResult};
use xcloom_worker::resolve_local_build_engine;

const MAX_HOOK_STDIN_BYTES: usize = 64 * 1024;

pub(crate) fn is_swift_file_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("swift"))
}

pub(crate) fn parse_claude_hook_file_path(raw: &[u8]) -> Option<PathBuf> {
    if raw.is_empty() {
        return None;
    }
    let slice = &raw[..raw.len().min(MAX_HOOK_STDIN_BYTES)];
    let val: Value = serde_json::from_slice(slice).ok()?;
    let path_str = val
        .get("tool_input")
        .and_then(|ti| {
            ti.get("file_path")
                .or_else(|| ti.get("path"))
                .and_then(Value::as_str)
        })
        .or_else(|| val.get("file_path").and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    Some(PathBuf::from(path_str))
}

pub(crate) fn read_hook_stdin_bounded() -> Option<Vec<u8>> {
    if std::io::stdin().is_terminal() {
        return None;
    }
    #[cfg(unix)]
    {
        let mut pfd = libc::pollfd {
            fd: 0,
            events: libc::POLLIN,
            revents: 0,
        };
        // Wait at most 10ms for Claude Code's piped PostToolUse JSON; never stall on an idle pipe.
        let ready = unsafe { libc::poll(&mut pfd, 1, 10) };
        if ready <= 0 || (pfd.revents & libc::POLLIN) == 0 {
            return None;
        }
        let mut out = Vec::new();
        let mut chunk = [0u8; 4096];
        while out.len() < MAX_HOOK_STDIN_BYTES {
            let max_read = (MAX_HOOK_STDIN_BYTES - out.len()).min(chunk.len());
            let n = unsafe { libc::read(0, chunk.as_mut_ptr().cast(), max_read) };
            if n <= 0 {
                break;
            }
            out.extend_from_slice(&chunk[..n as usize]);
            let mut next_pfd = libc::pollfd {
                fd: 0,
                events: libc::POLLIN,
                revents: 0,
            };
            let more = unsafe { libc::poll(&mut next_pfd, 1, 0) };
            if more <= 0 || (next_pfd.revents & libc::POLLIN) == 0 {
                break;
            }
        }
        (!out.is_empty()).then_some(out)
    }
    #[cfg(not(unix))]
    {
        let mut out = Vec::new();
        let _ = std::io::stdin()
            .take(MAX_HOOK_STDIN_BYTES as u64)
            .read_to_end(&mut out);
        (!out.is_empty()).then_some(out)
    }
}

fn is_no_modified_files_error(msg: &str) -> bool {
    let low = msg.to_ascii_lowercase();
    low.contains("no modified swift")
        || low.contains("no changed swift")
        || low.contains("no modified `.swift`")
        || low.contains("no modified .swift")
        || low.contains("no swift source files changed")
}

fn is_structural_or_index_fallback_error(msg: &str) -> bool {
    let low = msg.to_ascii_lowercase();
    low.contains("requires_full_rebuild")
        || low.contains("stored property")
        || low.contains("layout")
        || low.contains("hot-index.json")
        || low.contains("not found in direct hot index")
        || low.contains("multiple targets")
        || low.contains("dlopen")
}

fn skipped_hot_response(started: Instant, reason: impl Into<String>) -> HotReloadResponse {
    HotReloadResponse {
        ok: true,
        ms: round_ms(started.elapsed()),
        skipped: true,
        reason: Some(reason.into()),
        ..Default::default()
    }
}

/// Execute one complete hot-reload cycle: compile via Direct Engine `hot-index.json`, deliver to
/// the running `XCLoomHotAgent` loopback server, fall back to incremental Direct Engine rebuild
/// when structural changes require it, and capture optional screenshot + `visible_text`.
pub(crate) async fn execute_hot_reload_once(req: &HotReloadRequest) -> Result<HotReloadResponse> {
    let hook_stdin = if req.hook && req.file.is_none() {
        read_hook_stdin_bounded()
    } else {
        None
    };
    execute_hot_reload_once_with_hook_stdin(req, hook_stdin.as_deref()).await
}

struct HotReloadRunEnv<'a> {
    fallback: FallbackRebuildCtx<'a>,
    session: Option<&'a HotSessionState>,
    allow_fallback: bool,
    is_ios_device: bool,
}

async fn deliver_compiled_hot_patch(
    env: &HotReloadRunEnv<'_>,
    res: DirectHotPatchResult,
) -> Result<HotReloadResponse> {
    let req = env.fallback.req;
    let mut diagnostics = Vec::new();
    if !res.hot_ready {
        let msg = format_non_hot_ready_message(&res);
        diagnostics.push(CompilerDiagnostic {
            severity: "error".into(),
            file: Some(res.source_file.display().to_string()),
            line: None,
            column: None,
            message: msg.clone(),
            snippet: None,
        });
        if env.allow_fallback && std::env::consts::OS == "macos" {
            return run_fallback_incremental_rebuild(&env.fallback, diagnostics).await;
        }
        return Ok(HotReloadResponse {
            ok: req.hook,
            ms: round_ms(env.fallback.started.elapsed()),
            diagnostics,
            reason: Some(msg),
            reloaded: Some(false),
            dylib_path: Some(res.dylib_path),
            module_name: Some(res.module_name),
            compiled_files: res.compiled_files,
            ..Default::default()
        });
    }

    if env.is_ios_device {
        let room = req
            .device_tunnel
            .room_id
            .clone()
            .or_else(|| env.session.and_then(|s| s.room_id.clone()));
        return Ok(deliver_ios_device_patch(
            req,
            room.as_deref(),
            res,
            diagnostics,
            env.fallback.started,
        )
        .await);
    }

    let tok = resolve_loopback_token(
        env.fallback.hot_port,
        Some(env.fallback.repo_real),
        env.fallback.udid,
    );
    let delivery =
        send_loopback_reload_with_token(env.fallback.hot_port, &res.dylib_path, tok.as_deref());
    let (reloaded, rebound_swift, rebound_objc, rebound_symbols, reload_failed, fail_reason) =
        match delivery {
            Ok(rec) if rec.ok => {
                if rec.rebound_symbols == 0 && !res.compiled_files.is_empty() {
                    let diag = zero_rebound_diagnostic(&res, req.hook, "");
                    let msg = diag.message.clone();
                    diagnostics.push(diag);
                    (Some(false), Some(0), Some(0), Some(0), true, Some(msg))
                } else {
                    (
                        Some(true),
                        Some(rec.rebound_swift),
                        Some(rec.rebound_objc),
                        Some(rec.rebound_symbols),
                        false,
                        None,
                    )
                }
            }
            Ok(rec) => {
                let msg = rec
                    .error
                    .unwrap_or_else(|| "host agent rejected hot-patch dlopen".to_string());
                diagnostics.push(CompilerDiagnostic {
                    severity: "error".into(),
                    file: Some(res.source_file.display().to_string()),
                    line: None,
                    column: None,
                    message: msg.clone(),
                    snippet: None,
                });
                (Some(false), Some(0), Some(0), Some(0), true, Some(msg))
            }
            Err(err) => {
                let msg = format!(
                    "hot-patch compiled, but XCLoomHotAgent on 127.0.0.1:{} did not confirm reload: {err:#}",
                    env.fallback.hot_port
                );
                diagnostics.push(CompilerDiagnostic {
                    severity: if req.hook {
                        "warning".into()
                    } else {
                        "error".into()
                    },
                    file: Some(res.source_file.display().to_string()),
                    line: None,
                    column: None,
                    message: msg.clone(),
                    snippet: None,
                });
                (Some(false), None, None, None, true, Some(msg))
            }
        };

    if reload_failed && env.allow_fallback && std::env::consts::OS == "macos" {
        return run_fallback_incremental_rebuild(&env.fallback, diagnostics).await;
    }

    // Hook mode reports one line and drops visible text, so it skips the capture (an agent round
    // trip plus `simctl list`, ~0.3-0.5 s) unless a screenshot was asked for.
    let capture = req.screenshot || !req.hook;
    let (screenshot_path, visible_text) = if reloaded == Some(true) && capture {
        capture_screenshot_and_visible_text(
            env.fallback.repo_real,
            env.fallback.udid,
            env.fallback.platform.eq_ignore_ascii_case("ios-simulator"),
            env.fallback.hot_port,
            req.screenshot,
        )
    } else {
        (None, Vec::new())
    };

    Ok(HotReloadResponse {
        ok: if reload_failed { req.hook } else { true },
        ms: round_ms(env.fallback.started.elapsed()),
        screenshot_path,
        visible_text,
        diagnostics,
        reason: fail_reason,
        reloaded,
        rebound_swift,
        rebound_objc,
        rebound_symbols,
        dylib_path: Some(res.dylib_path),
        module_name: Some(res.module_name),
        compiled_files: res.compiled_files,
        ..Default::default()
    })
}

async fn handle_full_rebuild_required(
    env: &HotReloadRunEnv<'_>,
    res: DirectHotPatchResult,
) -> Result<HotReloadResponse> {
    let reason = res
        .rebuild_reason
        .unwrap_or_else(|| "structural Swift change requires full rebuild".to_string());
    let diag = CompilerDiagnostic {
        severity: if env.allow_fallback {
            "warning".into()
        } else {
            "error".into()
        },
        file: Some(res.source_file.display().to_string()),
        line: None,
        column: None,
        message: reason.clone(),
        snippet: None,
    };
    if env.allow_fallback && std::env::consts::OS == "macos" {
        return run_fallback_incremental_rebuild(&env.fallback, vec![diag]).await;
    }
    Ok(HotReloadResponse {
        requires_full_rebuild: true,
        ok: env.fallback.req.hook,
        ms: round_ms(env.fallback.started.elapsed()),
        diagnostics: vec![diag],
        reason: Some(reason),
        reloaded: Some(false),
        module_name: Some(res.module_name),
        compiled_files: res.compiled_files,
        ..Default::default()
    })
}

async fn handle_patch_compile_error(
    env: &HotReloadRunEnv<'_>,
    file_path: &Path,
    err: anyhow::Error,
) -> Result<HotReloadResponse> {
    let err_str = format!("{err:#}");
    if is_no_modified_files_error(&err_str) {
        return Ok(skipped_hot_response(
            env.fallback.started,
            "no modified Swift files since last build",
        ));
    }
    let mut diagnostics = parse_xcode_diagnostics(&err_str, Some(env.fallback.repo_real), 25);
    if diagnostics.is_empty() {
        diagnostics.push(CompilerDiagnostic {
            severity: "error".into(),
            file: (!file_path.as_os_str().is_empty()).then(|| file_path.display().to_string()),
            line: None,
            column: None,
            message: err_str.clone(),
            snippet: None,
        });
    }
    if env.allow_fallback
        && is_structural_or_index_fallback_error(&err_str)
        && std::env::consts::OS == "macos"
    {
        return run_fallback_incremental_rebuild(&env.fallback, diagnostics).await;
    }
    Ok(HotReloadResponse {
        ok: env.fallback.req.hook,
        ms: round_ms(env.fallback.started.elapsed()),
        diagnostics,
        reason: Some(err_str),
        reloaded: Some(false),
        ..Default::default()
    })
}

pub(crate) async fn execute_hot_reload_once_with_hook_stdin(
    req: &HotReloadRequest,
    hook_stdin: Option<&[u8]>,
) -> Result<HotReloadResponse> {
    let started = Instant::now();

    // PostToolUse `--hook` fast-exit #1: parse bounded stdin JSON and immediately skip non-Swift
    // edits in < 5 ms with ZERO disk scans, ZERO `hot-index.json` reads, and ZERO simulator calls.
    let hook_file_opt = if req.hook {
        let candidate = req
            .file
            .clone()
            .or_else(|| hook_stdin.and_then(parse_claude_hook_file_path));
        if let Some(ref p) = candidate
            && !is_swift_file_path(p)
            && !devux::is_watchable_resource_path(p)
        {
            return Ok(skipped_hot_response(started, "non-swift file"));
        }
        candidate
    } else {
        None
    };

    // Validate explicit `--engine` up front so typos fail immediately instead of being ignored.
    let _ = resolve_local_build_engine(req.engine.as_deref())?;

    let repo_given = crate::project_detect::resolve_repo_dir(&req.repo)?;
    let repo_real = crate::project_detect::rebase_to_native_ios_subdir(repo_given.clone());
    let session = load_hot_session_state(&repo_real);

    // PostToolUse `--hook` fast-exit #2: if no active hot-reload session is running, exit 0
    // immediately regardless of whether a stale `hot-index.json` exists on disk.
    if req.hook && session.is_none() {
        return Ok(skipped_hot_response(
            started,
            "no active hot-reload session",
        ));
    }
    if let Some(ref s) = session {
        renew_kept_run_simulator(s);
    }

    let allow_fallback = req.fallback_rebuild && !req.hook;
    let vcfg = XCLoomRepoConfig::load_optional(&repo_real)
        .ok()
        .flatten()
        .unwrap_or_default();
    let effective_scheme = req
        .scheme
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            session
                .as_ref()
                .map(|s| s.scheme.clone())
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| (!vcfg.scheme.trim().is_empty()).then(|| vcfg.scheme.clone()))
        .unwrap_or_default();
    let effective_platform = req
        .platform
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            session
                .as_ref()
                .map(|s| s.platform.clone())
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| (!vcfg.platform.trim().is_empty()).then(|| vcfg.platform.clone()))
        .unwrap_or_else(|| "ios-simulator".to_string());
    let work_dir = resolve_active_direct_hot_work_dir_for_platform(
        &repo_real,
        session.as_ref().and_then(|s| s.build_variant.as_ref()),
        Some(&effective_platform),
    );
    let hot_index_path = work_dir.join("hot-index.json");
    let effective_udid = req
        .udid
        .clone()
        .or_else(|| session.as_ref().and_then(|s| s.udid.clone()));
    let effective_hot_port = req
        .hot_port
        .or_else(|| session.as_ref().map(|s| s.hot_port).filter(|&p| p > 0))
        .or_else(|| {
            std::env::var("XCLOOM_HOT_PORT")
                .ok()
                .and_then(|s| s.trim().parse::<u16>().ok())
                .filter(|&p| p > 0)
        })
        .unwrap_or(DEFAULT_HOT_AGENT_PORT);

    let base_fallback = FallbackRebuildCtx {
        req,
        repo_real: &repo_real,
        scheme: &effective_scheme,
        platform: &effective_platform,
        udid: effective_udid.as_deref(),
        hot_port: effective_hot_port,
        team_id: &req.team_id,
        started,
    };
    if !hot_index_path.is_file() {
        if allow_fallback && std::env::consts::OS == "macos" {
            return run_fallback_incremental_rebuild(&base_fallback, Vec::new()).await;
        }
        return Ok(HotReloadResponse {
            ok: req.hook,
            ms: round_ms(started.elapsed()),
            diagnostics: vec![CompilerDiagnostic {
                severity: "error".into(),
                file: None,
                line: None,
                column: None,
                message: format!(
                    "no Direct Engine hot-index.json found at {}; run `xcloom dev` or `xcloom build` first (or pass fallback_rebuild: true)",
                    hot_index_path.display()
                ),
                snippet: None,
            }],
            reason: Some("missing hot-index.json".to_string()),
            reloaded: Some(false),
            ..Default::default()
        });
    }

    let effective_file_req = req.file.as_ref().or(hook_file_opt.as_ref());
    let file_path = match effective_file_req {
        Some(f) if f.is_absolute() => f.clone(),
        Some(f) => repo_given.join(f),
        None => PathBuf::new(),
    };
    if !file_path.as_os_str().is_empty() && devux::is_watchable_resource_path(&file_path) {
        match crate::hot_resource_reload::execute_hot_resource_reload(
            crate::hot_resource_reload::HotResourceReloadCtx {
                req,
                repo_real: &repo_real,
                work_dir: &work_dir,
                file_path: &file_path,
                effective_platform: &effective_platform,
                effective_udid: effective_udid.as_deref(),
                effective_hot_port,
                session: session.as_ref(),
                allow_fallback,
                started,
            },
        )
        .await?
        {
            crate::hot_resource_reload::HotResourceReloadStep::Respond(resp) => return Ok(*resp),
            crate::hot_resource_reload::HotResourceReloadStep::FallbackRebuild(diags) => {
                return run_fallback_incremental_rebuild(&base_fallback, diags).await;
            }
        }
    }

    let is_ios_device = is_device_platform(&effective_platform);
    let (signing_material, eff_team) = resolve_hot_signing_material(req, is_ios_device)?;
    let hot_opts = DirectHotPatchOptions {
        run: Default::default(),
        work_dir,
        file_path: file_path.clone(),
        scheme_or_target: (!effective_scheme.is_empty()).then(|| effective_scheme.clone()),
        platform: Some(effective_platform.clone()),
        out_dylib: req.out_dylib.clone(),
        developer_dir: req.developer_dir.clone(),
        team_id: eff_team.clone(),
        signing_material,
    };
    let patch_res = tokio::task::spawn_blocking(move || build_direct_hot_dylib(&hot_opts))
        .await
        .context("joining direct hot-patch compile task")?;

    let env = HotReloadRunEnv {
        fallback: FallbackRebuildCtx {
            team_id: &eff_team,
            ..base_fallback
        },
        session: session.as_ref(),
        allow_fallback,
        is_ios_device,
    };
    match patch_res {
        Ok(res) if !res.requires_full_rebuild => deliver_compiled_hot_patch(&env, res).await,
        Ok(res) => handle_full_rebuild_required(&env, res).await,
        Err(err) => handle_patch_compile_error(&env, &file_path, err).await,
    }
}
