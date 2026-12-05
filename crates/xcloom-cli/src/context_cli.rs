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
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn context_cli_add_list_use_current_rm_never_exposes_raw_tokens() {
        let mut env = xcloom_test_support::EnvGuard::cleared(&[
            "XCLOOM_CONFIG",
            "VELOX_CONFIG",
            "XCLOOM_CONTEXT",
        ]);
        let td = tempfile::tempdir().unwrap();
        let cfg_path = td.path().join("config.json");
        env.set("XCLOOM_CONFIG", &cfg_path);

        let secret_prod = "mock_prod_token_1234";
        let secret_staging = "mock_staging_token_5678";

        // 1. Add prod with --use via clap parser round-trip.
        let cli_add = crate::Cli::try_parse_from([
            "xcloom",
            "context",
            "add",
            "prod",
            "--url",
            "https://prod.example.com/",
            "--token",
            secret_prod,
            "--slot",
            "ios-prod",
            "--label",
            "Production",
            "--use",
            "--json",
        ])
        .expect("parse context add");
        let crate::Commands::Context(ctx_args) = cli_add.cmd else {
            panic!("expected Commands::Context");
        };
        let (add_json, add_lines) = execute_context_sub(ctx_args.sub, None).unwrap();
        assert_eq!(add_json["ok"], json!(true));
        assert_eq!(add_json["name"], json!("prod"));
        assert_eq!(add_json["current"], json!(true));
        assert_eq!(add_json["has_token"], json!(true));
        assert!(!add_json.to_string().contains(secret_prod));
        assert!(!add_lines.join("\n").contains(secret_prod));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "context config must be written with mode 0600");
        }

        // 2. Add staging without --use.
        let (add_stg, _) = execute_context_sub(
            ContextSub::Add {
                name: "staging".into(),
                url: "https://staging.example.com".into(),
                token: secret_staging.into(),
                ssh: String::new(),
                slot: "ios-staging".into(),
                label: "Staging".into(),
                set_current: false,
            },
            None,
        )
        .unwrap();
        assert_eq!(add_stg["current"], json!(false));
        assert_eq!(add_stg["has_token"], json!(true));

        // 3. `context list --json` MUST NEVER expose plaintext tokens.
        let (list_json, list_lines) = execute_context_sub(ContextSub::List, None).unwrap();
        let list_raw = list_json.to_string();
        assert_eq!(list_json["ok"], json!(true));
        assert_eq!(list_json["current_context"], json!("prod"));
        assert_eq!(list_json["contexts"].as_array().unwrap().len(), 2);
        assert!(
            !list_raw.contains(secret_prod) && !list_raw.contains(secret_staging),
            "context list JSON leaked raw token: {list_raw}"
        );
        assert!(
            !list_lines.join("\n").contains(secret_prod)
                && !list_lines.join("\n").contains(secret_staging),
            "context list human output leaked raw token"
        );
        for item in list_json["contexts"].as_array().unwrap() {
            assert!(
                item.get("token").is_none(),
                "must not include raw token key"
            );
            assert_eq!(item["has_token"], json!(true));
        }

        // 4. `context current` shows prod, and respects env override cleanly.
        let (cur_json, _) = execute_context_sub(ContextSub::Current, None).unwrap();
        assert_eq!(cur_json["current_context"], json!("prod"));
        assert_eq!(cur_json["source"], json!("config"));
        assert!(!cur_json.to_string().contains(secret_prod));

        let (cur_env_json, cur_env_lines) =
            execute_context_sub(ContextSub::Current, Some("staging")).unwrap();
        assert_eq!(cur_env_json["current_context"], json!("staging"));
        assert_eq!(cur_env_json["source"], json!("env"));
        assert!(cur_env_lines[0].contains("[XCLOOM_CONTEXT]"));
        assert!(!cur_env_json.to_string().contains(secret_staging));

        assert!(execute_context_sub(ContextSub::Current, Some("unknown-ctx")).is_err());

        // 5. `context use staging` switches active context and syncs top-level config.
        let (use_json, _) = execute_context_sub(
            ContextSub::Use {
                name: Some("staging".into()),
                unset: false,
            },
            None,
        )
        .unwrap();
        assert_eq!(use_json["current_context"], json!("staging"));
        assert!(!use_json.to_string().contains(secret_staging));
        let loaded = ClientConfig::load();
        assert_eq!(loaded.current_context.as_deref(), Some("staging"));
        assert_eq!(loaded.url, "https://staging.example.com");
        assert_eq!(loaded.token, secret_staging);

        // 6. `context use --unset` clears active context.
        let (unset_json, _) = execute_context_sub(
            ContextSub::Use {
                name: None,
                unset: true,
            },
            None,
        )
        .unwrap();
        assert!(unset_json["current_context"].is_null());
        assert_eq!(ClientConfig::load().current_context, None);

        // 7. `context rm staging` deletes staging and fails on unknown name.
        let (rm_json, _) = execute_context_sub(
            ContextSub::Rm {
                name: "staging".into(),
            },
            None,
        )
        .unwrap();
        assert_eq!(rm_json["removed"], json!(true));
        assert!(execute_context_sub(
            ContextSub::Rm {
                name: "staging".into(),
            },
            None,
        )
        .is_err());

        // 8. Invalid names rejected before write.
        assert!(execute_context_sub(
            ContextSub::Add {
                name: "../escape".into(),
                url: "https://example.com".into(),
                token: String::new(),
                ssh: String::new(),
                slot: String::new(),
                label: String::new(),
                set_current: false,
            },
            None,
        )
        .is_err());
    }
}
