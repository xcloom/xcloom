//! Named cloud/cluster context management (`xcloom context list|current|add|use|rm`).

use crate::output::Output;
use anyhow::{bail, Result};
use clap::{Args, Subcommand};
use serde_json::{json, Value};
use xcloom_core::config::{is_valid_context_name, ClientConfig, CloudContext};

#[derive(Args, Clone, Debug)]
pub(crate) struct ContextArgs {
    #[command(subcommand)]
    pub(crate) sub: ContextSub,
}

#[derive(Subcommand, Clone, Debug)]
pub(crate) enum ContextSub {
    /// List saved cloud/cluster contexts (never prints plaintext tokens)
    List,
    /// Show the active cloud/cluster context (respects XCLOOM_CONTEXT)
    Current,
    /// Add or update a named cloud/cluster context in ~/.config/xcloom/config.json (mode 0600)
    Add {
        /// Context name (1..=64 ASCII [a-zA-Z0-9._-], not '.' or '..')
        name: String,
        /// XCLoom Cloud or self-hosted server URL (e.g. https://cloud.xcloom.dev)
        #[arg(long, default_value = "", hide_default_value = true)]
        url: String,
        /// Bearer access token saved for this context (never echoed in `list`/`current`)
        #[arg(long, default_value = "", hide_default_value = true)]
        token: String,
        /// SSH host to tunnel through to a self-hosted server on localhost
        #[arg(long, default_value = "", hide_default_value = true)]
        ssh: String,
        /// Name of the saved token (`xcloom login --slot`) this context uses by default
        #[arg(long, default_value = "", hide_default_value = true)]
        slot: String,
        /// Optional human-readable label for this context (e.g. "Production US")
        #[arg(long, default_value = "", hide_default_value = true)]
        label: String,
        /// Immediately switch the active context to this entry
        #[arg(long = "use")]
        set_current: bool,
    },
    /// Switch the active cloud/cluster context, or clear it with --unset
    Use {
        /// Context name to activate
        #[arg(conflicts_with = "unset")]
        name: Option<String>,
        /// Clear the active context without deleting saved contexts
        #[arg(long)]
        unset: bool,
    },
    /// Remove a saved cloud/cluster context
    Rm {
        /// Context name to remove
        name: String,
    },
}

fn context_summary_json(name: &str, ctx: &CloudContext, is_current: bool) -> Value {
    json!({
        "name": name,
        "current": is_current,
        "url": ctx.url,
        "ssh_host": ctx.ssh_host,
        "slot_id": ctx.slot_id,
        "label": ctx.label,
        "has_token": !ctx.token.trim().is_empty(),
    })
}

fn format_context_line(name: &str, ctx: &CloudContext, is_current: bool) -> String {
    let marker = if is_current { "*" } else { " " };
    let target = if !ctx.url.trim().is_empty() {
        ctx.url.trim()
    } else if !ctx.ssh_host.trim().is_empty() {
        "http://127.0.0.1:1924"
    } else {
        "<unset>"
    };
    let mut parts = vec![format!("{marker} {name:<16} {target}")];
    if !ctx.ssh_host.trim().is_empty() {
        parts.push(format!("ssh={}", ctx.ssh_host.trim()));
    }
    if !ctx.slot_id.trim().is_empty() {
        parts.push(format!("slot={}", ctx.slot_id.trim()));
    }
    parts.push(if !ctx.token.trim().is_empty() {
        "token=saved".to_string()
    } else {
        "token=none".to_string()
    });
    if !ctx.label.trim().is_empty() {
        parts.push(format!("({})", ctx.label.trim()));
    }
    parts.join("  ")
}

pub(crate) fn run_context_cmd(args: ContextArgs, out: Output) -> Result<()> {
    let env_ctx = std::env::var("XCLOOM_CONTEXT")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let (payload, human_lines) = execute_context_sub(args.sub, env_ctx.as_deref())?;
    out.emit_or(false, &payload, || {
        for line in &human_lines {
            println!("{line}");
        }
    })?;
    Ok(())
}

pub(crate) fn execute_context_sub(
    sub: ContextSub,
    env_context: Option<&str>,
) -> Result<(Value, Vec<String>)> {
    let mut cfg = ClientConfig::load();
    match sub {
        ContextSub::List => {
            let active_name = env_context
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or(cfg.current_context.as_deref());
            let mut entries = Vec::with_capacity(cfg.contexts.len());
            let mut lines = Vec::new();
            for (name, ctx) in &cfg.contexts {
                let is_cur = active_name == Some(name.as_str());
                entries.push(context_summary_json(name, ctx, is_cur));
                lines.push(format_context_line(name, ctx, is_cur));
            }
            if lines.is_empty() {
                lines.push(
                    "xcloom: no saved contexts (add one with `xcloom context add <name> --url <url> --token <token>`)"
                        .to_string(),
                );
            }
            let payload = json!({
                "ok": true,
                "current_context": active_name,
                "configured_context": cfg.current_context,
                "env_override": env_context,
                "contexts": entries,
            });
            Ok((payload, lines))
        }
        ContextSub::Current => {
            let env_clean = env_context.map(str::trim).filter(|s| !s.is_empty());
            let (active_name, source) = if let Some(name) = env_clean {
                // Validate explicit XCLOOM_CONTEXT override loudly so typos are caught immediately.
                let _ = cfg.resolve_context_override(name)?;
                (Some(name.to_string()), "env")
            } else if let Some(ref cur) = cfg.current_context {
                (Some(cur.clone()), "config")
            } else {
                (None, "none")
            };

            let detail = active_name
                .as_deref()
                .and_then(|n| cfg.contexts.get(n).map(|c| (n, c)));
            let mut payload = json!({
                "ok": true,
                "current_context": active_name,
                "configured_context": cfg.current_context,
                "source": source,
            });
            let lines = if let Some((name, ctx)) = detail {
                if let Some(obj) = payload.as_object_mut() {
                    obj.insert("context".into(), context_summary_json(name, ctx, true));
                }
                let mut line = format_context_line(name, ctx, true);
                if source == "env" {
                    line.push_str("  [XCLOOM_CONTEXT]");
                }
                vec![line]
            } else if let Some(ref name) = active_name {
                vec![format!(
                    "xcloom: current context '{name}' is not present in saved contexts"
                )]
            } else {
                vec!["xcloom: no active context".to_string()]
            };
            Ok((payload, lines))
        }
        ContextSub::Add {
            name,
            url,
            token,
            ssh,
            slot,
            label,
            set_current,
        } => {
            if !is_valid_context_name(&name) {
                bail!(
                    "invalid context name '{name}': expected 1..=64 ASCII [a-zA-Z0-9._-] characters (not '.' or '..')"
                );
            }
            if url.trim().is_empty() && ssh.trim().is_empty() {
                bail!("`xcloom context add` requires `--url <url>` or `--ssh <host>`");
            }
            let ctx = CloudContext {
                url,
                token,
                ssh_host: ssh,
                slot_id: slot,
                label,
            };
            cfg.upsert_context(&name, ctx, set_current)?;
            let saved_path = cfg.save()?;
            let stored = cfg
                .contexts
                .get(&name)
                .expect("upserted context must exist");
            let is_cur = cfg.current_context.as_deref() == Some(name.as_str());
            let mut payload = context_summary_json(&name, stored, is_cur);
            if let Some(obj) = payload.as_object_mut() {
                obj.insert("ok".into(), json!(true));
                obj.insert("config_path".into(), json!(saved_path));
            }
            let status_note = if is_cur { " (active)" } else { "" };
            let lines = vec![format!(
                "xcloom: saved context '{name}'{status_note} -> {} ({})",
                if stored.url.is_empty() {
                    stored.ssh_host.as_str()
                } else {
                    stored.url.as_str()
                },
                saved_path.display()
            )];
            Ok((payload, lines))
        }
        ContextSub::Use { name, unset } => {
            if unset {
                cfg.unset_current_context();
                let saved_path = cfg.save()?;
                let payload = json!({
                    "ok": true,
                    "current_context": Value::Null,
                    "unset": true,
                    "config_path": saved_path,
                });
                return Ok((payload, vec!["xcloom: cleared active context".to_string()]));
            }
            let Some(target) = name.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
                bail!("pass a context name (`xcloom context use <name>`) or `--unset`");
            };
            let used = cfg.use_context(target)?.clone();
            let saved_path = cfg.save()?;
            let mut payload = context_summary_json(target, &used, true);
            if let Some(obj) = payload.as_object_mut() {
                obj.insert("ok".into(), json!(true));
                obj.insert("current_context".into(), json!(target));
                obj.insert("config_path".into(), json!(saved_path));
            }
            let lines = vec![format!(
                "xcloom: switched active context to '{target}' ({})",
                if used.url.is_empty() {
                    used.ssh_host.as_str()
                } else {
                    used.url.as_str()
                }
            )];
            Ok((payload, lines))
        }
        ContextSub::Rm { name } => {
            let removed = cfg.remove_context(&name)?;
            if !removed {
                bail!("unknown context '{name}'");
            }
            let saved_path = cfg.save()?;
            let payload = json!({
                "ok": true,
                "removed": true,
                "name": name,
                "current_context": cfg.current_context,
                "config_path": saved_path,
            });
            let lines = vec![format!("xcloom: removed context '{name}'")];
            Ok((payload, lines))
        }
    }
}

#[cfg(test)]
#[path = "context_cli_tests.rs"]
mod tests;
