//! `xcloom mcp install` / `xcloom mcp uninstall`.
//!
//! Registers (or removes) the `xcloom` stdio MCP server in Claude Code, Codex, Antigravity,
//! Cursor, OpenCode, Zed, VS Code, and Windsurf configuration files while leaving everything else
//! alone:
//!
//! - A file that cannot be parsed is never rewritten: that client fails, the error names the
//!   file and the parse position and prints the entry to add by hand, and the other selected
//!   clients are still configured.
//! - JSON files are read as JSONC (`//` and `/* */` comments, trailing commas), which VS Code,
//!   Zed, Cursor and OpenCode accept. They keep their key order, number literals, and string
//!   escapes (an order-preserving tree built on `serde_json::value::RawValue`, local to this
//!   module, so serde_json's global map ordering is untouched). Comments are not kept when a
//!   file is rewritten; the backup has them and the report says so.
//! - User-level configs get the absolute path of this binary: GUI apps started from the Dock
//!   or Finder get launchd's `PATH`, which has neither Homebrew nor `~/.local/bin`. Repo
//!   configs get the bare `xcloom` so committed files carry no home path.
//! - Codex's TOML config is edited textually at spans reported by `toml_edit`, so
//!   comments and formatting outside the `xcloom` table are byte-identical.
//! - Every change to an existing file first writes a backup: `<file>.xcloom-backup-<unix-seconds>`
//!   outside git work trees, `.xcloom/backups/` (which ignores itself) inside one,
//!   (same permissions), then replaces the file atomically (temp file, fsync, rename).
//! - Running the same command twice changes nothing and writes no second backup.

use anyhow::{anyhow, bail, Context, Result};
use serde::de::{Deserializer, MapAccess, Visitor};
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{json, Value};
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::devux::{ensure_no_symlink_file_target, read_regular_file_no_symlinks};
use xcloom_core::config::home_dir;

pub const SERVER_NAME: &str = "xcloom";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Install,
    Uninstall,
}

impl Op {
    fn verb(self) -> &'static str {
        match self {
            Op::Install => "install",
            Op::Uninstall => "uninstall",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Client {
    Claude,
    Cursor,
    Codex,
    Zed,
    Vscode,
    Antigravity,
    Windsurf,
    OpenCode,
}

impl Client {
    fn name(self) -> &'static str {
        match self {
            Client::Claude => "claude",
            Client::Cursor => "cursor",
            Client::Codex => "codex",
            Client::Zed => "zed",
            Client::Vscode => "vscode",
            Client::Antigravity => "antigravity",
            Client::Windsurf => "windsurf",
            Client::OpenCode => "opencode",
        }
    }

    fn json_spec(self) -> Option<JsonServerSpec> {
        match self {
            Client::Claude | Client::Cursor | Client::Antigravity | Client::Windsurf => {
                Some(MCP_SERVERS_SPEC)
            }
            Client::Zed => Some(ZED_SPEC),
            Client::Vscode => Some(VSCODE_SPEC),
            Client::OpenCode => Some(OPENCODE_SPEC),
            Client::Codex => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JsonEntryFormat {
    /// `{ "command": "<cmd>", "args": ["mcp"] }` (with optional `"type": "stdio"`).
    CommandArgs { include_stdio_type: bool },
    /// OpenCode: `{ "type": "local", "command": ["<cmd>", "mcp"], "enabled": true }`.
    OpenCodeLocal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct JsonServerSpec {
    container_key: &'static str,
    format: JsonEntryFormat,
    default_schema: Option<&'static str>,
}

const MCP_SERVERS_SPEC: JsonServerSpec = JsonServerSpec {
    container_key: "mcpServers",
    format: JsonEntryFormat::CommandArgs {
        include_stdio_type: false,
    },
    default_schema: None,
};

const ZED_SPEC: JsonServerSpec = JsonServerSpec {
    container_key: "context_servers",
    format: JsonEntryFormat::CommandArgs {
        include_stdio_type: false,
    },
    default_schema: None,
};

const VSCODE_SPEC: JsonServerSpec = JsonServerSpec {
    container_key: "servers",
    format: JsonEntryFormat::CommandArgs {
        include_stdio_type: true,
    },
    default_schema: None,
};

const OPENCODE_SPEC: JsonServerSpec = JsonServerSpec {
    container_key: "mcp",
    format: JsonEntryFormat::OpenCodeLocal,
    default_schema: Some("https://opencode.ai/config.json"),
};

/// Options shared by `mcp install` and `mcp uninstall`.
pub struct ConfigRequest<'a> {
    pub op: Op,
    pub repo: &'a Path,
    pub claude: bool,
    pub cursor: bool,
    pub codex: bool,
    pub opencode: bool,
    pub zed: bool,
    pub vscode: bool,
    pub antigravity: bool,
    pub windsurf: bool,
    pub all: bool,
    pub global: bool,
    /// When true (used by `xcloom init`), never redirect repo-local clients such as Antigravity
    /// into `$HOME`.
    pub repo_local_only: bool,
    /// Optional home directory override for isolated unit tests (avoids mutating real `$HOME`).
    pub home_override: Option<&'a Path>,
    pub dry_run: bool,
    pub json: bool,
}

/// The `command` values written into client configs.
#[derive(Clone, Debug)]
pub struct ServerCommands {
    /// Written into user-level configs: the `PATH` entry when `xcloom` on `PATH` is this binary
    /// (for example Homebrew's `/opt/homebrew/bin/xcloom` symlink, which survives upgrades),
    /// else `current_exe()` without resolving symlinks.
    pub global: String,
    /// The first `xcloom` on `PATH`, when there is one.
    pub path_entry: Option<PathBuf>,
    /// `path_entry` is this binary.
    pub on_path: bool,
    /// This binary, when the OS reports it.
    pub exe: Option<PathBuf>,
}

impl ServerCommands {
    /// Repo configs are committed, so they always name the bare `xcloom`.
    fn for_target(&self, target: &Target) -> &str {
        if target.global {
            &self.global
        } else {
            SERVER_NAME
        }
    }
}

fn first_xcloom_on_path() -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    std::env::split_paths(&path_var)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(SERVER_NAME))
        .find(|cand| cand.is_file())
}

pub fn resolve_server_commands() -> ServerCommands {
    let exe = std::env::current_exe()
        .ok()
        .and_then(|p| std::path::absolute(&p).ok());
    let exe_real = exe.as_deref().and_then(|p| fs::canonicalize(p).ok());
    let path_entry = first_xcloom_on_path();
    let on_path = match (&path_entry, &exe_real) {
        (Some(cand), Some(real)) => fs::canonicalize(cand).ok().as_ref() == Some(real),
        _ => false,
    };
    let global = if on_path {
        path_entry.as_ref()
    } else {
        exe.as_ref()
    }
    .map(|p| p.to_string_lossy().into_owned())
    .unwrap_or_else(|| SERVER_NAME.to_string());
    ServerCommands {
        global,
        path_entry,
        on_path,
        exe,
    }
}

/// Warnings about the commands chosen for `targets`, printed with the report.
fn command_warnings(cmds: &ServerCommands, targets: &[Target]) -> Vec<String> {
    let mut out = Vec::new();
    if targets.iter().any(|t| t.global) && cmds.exe.is_none() && !cmds.on_path {
        out.push(
            "the OS did not report this binary's path, so user-level configs name the bare `xcloom`; apps started from the Dock or Finder may not find it".to_string(),
        );
    }
    if targets.iter().any(|t| !t.global) && !cmds.on_path {
        let dir = cmds
            .exe
            .as_deref()
            .and_then(Path::parent)
            .map(|d| d.display().to_string())
            .unwrap_or_else(|| "the directory that holds xcloom".to_string());
        let found = match &cmds.path_entry {
            Some(other) => format!(
                "`xcloom` on PATH is a different binary ({})",
                other.display()
            ),
            None => "`xcloom` is not on PATH".to_string(),
        };
        out.push(format!(
            "repo configs start the bare `xcloom`, but {found}; add {dir} to PATH so editors can start the server"
        ));
    }
    out
}

struct Target {
    client: Client,
    base: PathBuf,
    segs: Vec<String>,
    /// Permission bits for a newly created file.
    new_mode: u32,
    /// A user-level file (not inside the repository).
    global: bool,
}

impl Target {
    fn segs(&self) -> Vec<&str> {
        self.segs.iter().map(String::as_str).collect()
    }
    fn path(&self) -> PathBuf {
        let mut p = self.base.clone();
        for s in &self.segs {
            p.push(s);
        }
        p
    }
}

/// Antigravity reads only `~/.gemini/config/mcp_config.json`, so `--antigravity` and `--all`
/// write it even without `--global`; `xcloom init` (`repo_local_only`) never does.
fn antigravity_redirects_to_global(req: &ConfigRequest) -> bool {
    !req.global && (req.antigravity || req.all) && !req.repo_local_only
}

fn resolve_targets(req: &ConfigRequest) -> Result<Vec<Target>> {
    let home = req
        .home_override
        .map(Path::to_path_buf)
        .unwrap_or_else(home_dir);
    let repo_base = if req.global {
        None
    } else {
        Some(
            fs::canonicalize(req.repo)
                .with_context(|| format!("resolving {}", req.repo.display()))?,
        )
    };
    let none_selected = !req.claude
        && !req.cursor
        && !req.codex
        && !req.opencode
        && !req.zed
        && !req.vscode
        && !req.antigravity
        && !req.windsurf
        && !req.all;
    let mut out = Vec::new();
    let segs = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    if req.claude || req.all || none_selected {
        out.push(match &repo_base {
            Some(r) => Target {
                client: Client::Claude,
                base: r.clone(),
                segs: segs(&[".mcp.json"]),
                new_mode: 0o644,
                global: false,
            },
            None => Target {
                client: Client::Claude,
                base: home.clone(),
                segs: segs(&[".claude.json"]),
                new_mode: 0o600,
                global: true,
            },
        });
    }
    if req.cursor || req.all {
        out.push(match &repo_base {
            Some(r) => Target {
                client: Client::Cursor,
                base: r.clone(),
                segs: segs(&[".cursor", "mcp.json"]),
                new_mode: 0o644,
                global: false,
            },
            None => Target {
                client: Client::Cursor,
                base: home.clone(),
                segs: segs(&[".cursor", "mcp.json"]),
                new_mode: 0o600,
                global: true,
            },
        });
    }
    if req.codex || req.all {
        out.push(match &repo_base {
            Some(r) => Target {
                client: Client::Codex,
                base: r.clone(),
                segs: segs(&[".codex", "config.toml"]),
                new_mode: 0o644,
                global: false,
            },
            None => match std::env::var_os("CODEX_HOME").filter(|v| !v.is_empty()) {
                Some(ch) if req.home_override.is_none() => Target {
                    client: Client::Codex,
                    base: PathBuf::from(ch),
                    segs: segs(&["config.toml"]),
                    new_mode: 0o600,
                    global: true,
                },
                _ => Target {
                    client: Client::Codex,
                    base: home.clone(),
                    segs: segs(&[".codex", "config.toml"]),
                    new_mode: 0o600,
                    global: true,
                },
            },
        });
    }
    if req.zed || req.all {
        out.push(match &repo_base {
            Some(r) => Target {
                client: Client::Zed,
                base: r.clone(),
                segs: segs(&[".zed", "settings.json"]),
                new_mode: 0o644,
                global: false,
            },
            None => Target {
                client: Client::Zed,
                base: home.clone(),
                segs: segs(&[".config", "zed", "settings.json"]),
                new_mode: 0o600,
                global: true,
            },
        });
    }
    if req.vscode || req.all {
        out.push(match &repo_base {
            Some(r) => Target {
                client: Client::Vscode,
                base: r.clone(),
                segs: segs(&[".vscode", "mcp.json"]),
                new_mode: 0o644,
                global: false,
            },
            None => match std::env::var_os("XCLOOM_VSCODE_USER_DIR").filter(|v| !v.is_empty()) {
                Some(dir) if req.home_override.is_none() => Target {
                    client: Client::Vscode,
                    base: PathBuf::from(dir),
                    segs: segs(&["mcp.json"]),
                    new_mode: 0o600,
                    global: true,
                },
                _ => {
                    #[cfg(target_os = "macos")]
                    let target = Target {
                        client: Client::Vscode,
                        base: home.clone(),
                        segs: segs(&["Library", "Application Support", "Code", "User", "mcp.json"]),
                        new_mode: 0o600,
                        global: true,
                    };
                    #[cfg(not(target_os = "macos"))]
                    let target = Target {
                        client: Client::Vscode,
                        base: home.clone(),
                        segs: segs(&[".vscode", "mcp.json"]),
                        new_mode: 0o600,
                        global: true,
                    };
                    target
                }
            },
        });
    }
    if req.antigravity || req.all {
        if req.global || antigravity_redirects_to_global(req) {
            // Antigravity 2.0 / CLI (`agy`) reads `~/.gemini/config/mcp_config.json`.
            out.push(Target {
                client: Client::Antigravity,
                base: home.clone(),
                segs: segs(&[".gemini", "config", "mcp_config.json"]),
                new_mode: 0o600,
                global: true,
            });
            // Also update legacy Antigravity IDE v1 config when that directory already exists.
            let legacy_dir = home.join(".gemini").join("antigravity");
            if fs::symlink_metadata(&legacy_dir)
                .map(|m| m.is_dir() && !m.file_type().is_symlink())
                .unwrap_or(false)
            {
                out.push(Target {
                    client: Client::Antigravity,
                    base: home.clone(),
                    segs: segs(&[".gemini", "antigravity", "mcp_config.json"]),
                    new_mode: 0o600,
                    global: true,
                });
            }
        } else if req.op == Op::Uninstall {
            // Antigravity never reads `<repo>/.antigravity/mcp.json`; on uninstall only, clean up
            // any legacy file written by an older version if it already exists on disk.
            if let Some(r) = &repo_base {
                let legacy_repo_file = r.join(".antigravity").join("mcp.json");
                if fs::symlink_metadata(&legacy_repo_file)
                    .map(|m| m.is_file() && !m.file_type().is_symlink())
                    .unwrap_or(false)
                {
                    out.push(Target {
                        client: Client::Antigravity,
                        base: r.clone(),
                        segs: segs(&[".antigravity", "mcp.json"]),
                        new_mode: 0o644,
                        global: false,
                    });
                }
            }
        }
    }
    if req.windsurf || req.all {
        out.push(match &repo_base {
            Some(r) => Target {
                client: Client::Windsurf,
                base: r.clone(),
                segs: segs(&[".windsurf", "mcp.json"]),
                new_mode: 0o644,
                global: false,
            },
            None => Target {
                client: Client::Windsurf,
                base: home.clone(),
                segs: segs(&[".codeium", "windsurf", "mcp_config.json"]),
                new_mode: 0o600,
                global: true,
            },
        });
    }
    if req.opencode || req.all {
        out.push(match &repo_base {
            Some(r) => Target {
                client: Client::OpenCode,
                base: r.clone(),
                segs: segs(&["opencode.json"]),
                new_mode: 0o644,
                global: false,
            },
            None => match std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
                Some(xdg) if req.home_override.is_none() => Target {
                    client: Client::OpenCode,
                    base: PathBuf::from(xdg),
                    segs: segs(&["opencode", "opencode.json"]),
                    new_mode: 0o600,
                    global: true,
                },
                _ => Target {
                    client: Client::OpenCode,
                    base: home.clone(),
                    segs: segs(&[".config", "opencode", "opencode.json"]),
                    new_mode: 0o600,
                    global: true,
                },
            },
        });
    }
    Ok(out)
}

/// Result of planning one file edit.
#[derive(Debug, PartialEq, Eq)]
enum Edit {
    /// Install: the entry is already present with the same command and args.
    Unchanged,
    /// Uninstall: there is no file or no `xcloom` entry.
    NotPresent,
    Write {
        text: String,
        status: &'static str,
        /// The original JSONC file had comments, which the rewritten file does not keep.
        drops_comments: bool,
    },
}

struct Planned {
    target: Target,
    original: Option<String>,
    edit: Edit,
    note: Option<String>,
}

fn plan_target(req: &ConfigRequest, cmds: &ServerCommands, target: Target) -> Result<Planned> {
    let segs = target.segs();
    let path = ensure_no_symlink_file_target(&target.base, &segs)?;
    let original = read_regular_file_no_symlinks(&target.base, &segs)
        .with_context(|| format!("reading {}", path.display()))?;
    let display = path.display().to_string();
    let command = cmds.for_target(&target);
    let edit = match target.client.json_spec() {
        Some(spec) => edit_json_with_spec(original.as_deref(), req.op, command, &display, spec)?,
        None => edit_codex_toml(original.as_deref(), req.op, command, &display)?,
    };
    let agy_redirected = antigravity_redirects_to_global(req);
    let mut notes = Vec::new();
    match target.client {
        Client::Codex => notes.extend(legacy_codex_json_note(&target)),
        Client::Antigravity if agy_redirected && req.op == Op::Install => notes.push(
            "Antigravity loads MCP servers globally; wrote ~/.gemini/config/mcp_config.json (global config even without --global)".to_string(),
        ),
        Client::Antigravity if !req.global && req.op == Op::Install => notes.push(
            "Antigravity reads global MCP servers from ~/.gemini/config/mcp_config.json; run `xcloom mcp install --antigravity` to activate xcloom across Antigravity sessions".to_string(),
        ),
        _ => {}
    }
    if let Edit::Write {
        drops_comments: true,
        ..
    } = edit
    {
        notes.push(
            "the file has comments, which the rewritten file does not keep; the backup holds the original".to_string(),
        );
    }
    Ok(Planned {
        target,
        original,
        edit,
        note: (!notes.is_empty()).then(|| notes.join("; ")),
    })
}

fn error_entry(client: Client, path: &Path, dry_run: bool, err: &anyhow::Error) -> Value {
    json!({
        "client": client.name(),
        "path": path,
        "status": "error",
        "changed": false,
        "dry_run": dry_run,
        "backup": Value::Null,
        "preview": Value::Null,
        "note": Value::Null,
        "error": format!("{err:#}"),
    })
}

enum Step {
    Planned(Planned),
    Failed(Value),
}

/// Execute Phase 1 (validate/plan) + Phase 2 (atomic write) and return the structured JSON
/// report without printing to stdout (used by both `xcloom mcp install/uninstall` and `xcloom init`).
///
/// A client whose file cannot be read, parsed, or written gets a `status: "error"` entry and
/// its message in `errors`; the other clients are still configured.
pub fn apply(req: &ConfigRequest) -> Result<Value> {
    let cmds = resolve_server_commands();
    let targets = resolve_targets(req)?;
    #[cfg(test)]
    assert!(
        req.home_override.is_some() || targets.iter().all(|t| !t.global),
        "unit tests must set home_override before touching user-level configs"
    );
    let warnings = match req.op {
        Op::Install => command_warnings(&cmds, &targets),
        Op::Uninstall => Vec::new(),
    };
    let saw_antigravity = targets.iter().any(|t| t.client == Client::Antigravity);

    // Phase 1: read and plan every file. A client that fails here gets nothing written.
    let steps: Vec<Step> = targets
        .into_iter()
        .map(|target| {
            let (client, path) = (target.client, target.path());
            plan_target(req, &cmds, target)
                .map(Step::Planned)
                .unwrap_or_else(|e| Step::Failed(error_entry(client, &path, req.dry_run, &e)))
        })
        .collect();

    // Phase 2: write.
    let mut results = Vec::new();
    for step in steps {
        let p = match step {
            Step::Planned(p) => p,
            Step::Failed(entry) => {
                results.push(entry);
                continue;
            }
        };
        let path = p.target.path();
        let (status, changed, preview) = match &p.edit {
            Edit::Unchanged => ("unchanged", false, None),
            Edit::NotPresent => ("not_present", false, None),
            Edit::Write { text, status, .. } => (*status, true, Some(text.clone())),
        };
        let mut backup = None;
        if let (false, Edit::Write { text, .. }) = (req.dry_run, &p.edit) {
            match write_atomically(&p.target, p.original.as_deref(), text) {
                Ok(b) => backup = b,
                Err(e) => {
                    results.push(error_entry(p.target.client, &path, req.dry_run, &e));
                    continue;
                }
            }
        }
        let command = match req.op {
            Op::Install => Some(cmds.for_target(&p.target)),
            Op::Uninstall => None,
        };
        results.push(json!({
            "client": p.target.client.name(),
            "path": path,
            "status": status,
            "changed": changed,
            "dry_run": req.dry_run,
            "command": command,
            "backup": backup,
            "preview": preview,
            "note": p.note,
        }));
    }
    if (req.antigravity || req.all) && !saw_antigravity {
        let cmd_hint = match req.op {
            Op::Install => "xcloom mcp install --antigravity",
            Op::Uninstall => "xcloom mcp uninstall --antigravity",
        };
        results.push(json!({
            "client": Client::Antigravity.name(),
            "path": "~/.gemini/config/mcp_config.json",
            "status": "requires_global",
            "changed": false,
            "dry_run": req.dry_run,
            "backup": Value::Null,
            "preview": Value::Null,
            "note": format!(
                "Antigravity reads global MCP servers from ~/.gemini/config/mcp_config.json (never a repo-local file); run `{cmd_hint}` or pass `--global`"
            ),
        }));
    }
    let errors: Vec<Value> = results
        .iter()
        .filter(|r| r["status"] == "error")
        .map(|r| r["error"].clone())
        .collect();

    let list_key = match req.op {
        Op::Install => "installed",
        Op::Uninstall => "uninstalled",
    };
    Ok(json!({
        "action": req.op.verb(),
        "dry_run": req.dry_run,
        "global_command": cmds.global,
        "xcloom_on_path": cmds.on_path,
        "warnings": warnings,
        "errors": errors,
        list_key: results,
    }))
}

/// The combined error for every client that failed in an [`apply`] report.
pub fn report_error(report: &Value) -> Option<anyhow::Error> {
    let msgs: Vec<&str> = report["errors"]
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    (!msgs.is_empty()).then(|| anyhow!("{}", msgs.join("\n\n")))
}

pub fn run(req: &ConfigRequest) -> Result<()> {
    let report = apply(req)?;
    let failure = report_error(&report);
    if req.json {
        let msg = failure.as_ref().map(|e| format!("{e:#}"));
        crate::output::emit_json_report(&report, msg.as_deref().map(|m| ("runtime_error", m)))?;
        return failure.map_or(Ok(()), Err);
    }
    let list_key = match req.op {
        Op::Install => "installed",
        Op::Uninstall => "uninstalled",
    };
    let verb = req.op.verb();
    let results = report[list_key]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    for r in results {
        let path = r["path"].as_str().unwrap_or("");
        let client = r["client"].as_str().unwrap_or("");
        let status = r["status"].as_str().unwrap_or("");
        let line = match (status, req.dry_run) {
            ("error", _) => format!("{path}: not changed (error below)"),
            ("unchanged", _) => format!("{path} already registers xcloom; unchanged"),
            ("not_present", _) => {
                format!("{path}: xcloom is not registered there; nothing to remove")
            }
            ("requires_global", _) => {
                format!("{path}: skipped repo-local write (loads global config only)")
            }
            (s, true) => format!(
                "would {} {path} (dry run, nothing written)",
                dry_run_verb(s)
            ),
            (s, false) => format!("{s} {path}"),
        };
        println!("xcloom mcp {verb} ({client}): {line}");
        if let Some(c) = r["command"].as_str() {
            println!("  server command: {c} mcp");
        }
        if let Some(b) = r["backup"].as_str() {
            println!("  backup of the previous file: {b}");
        }
        if let Some(n) = r["note"].as_str() {
            println!("  note: {n}");
        }
    }
    for w in report["warnings"].as_array().into_iter().flatten() {
        if let Some(w) = w.as_str() {
            eprintln!("xcloom: warning: {w}");
        }
    }
    failure.map_or(Ok(()), Err)
}

fn legacy_codex_json_note(target: &Target) -> Option<String> {
    let mut legacy = target.path();
    legacy.set_file_name("mcp.json");
    legacy.is_file().then(|| {
        format!(
            "{} was written by an older xcloom; Codex does not read it and it can be deleted",
            legacy.display()
        )
    })
}

// ---------------------------------------------------------------------------
// JSON (Claude Code `.mcp.json` / `~/.claude.json`, Cursor `mcp.json`)
// ---------------------------------------------------------------------------

/// Order-preserving JSON tree. Scalars keep their exact source text.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Node {
    Scalar(String),
    Array(Vec<Node>),
    Object(Vec<(String, Node)>),
}

struct OrderedMap<'a>(Vec<(String, &'a RawValue)>);

impl<'de> Deserialize<'de> for OrderedMap<'de> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = OrderedMap<'de>;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some((k, v)) = map.next_entry::<String, &'de RawValue>()? {
                    out.push((k, v));
                }
                Ok(OrderedMap(out))
            }
        }
        d.deserialize_map(V)
    }
}

fn parse_node(text: &str) -> serde_json::Result<Node> {
    let raw: &RawValue = serde_json::from_str(text)?;
    node_from_raw(raw)
}

fn node_from_raw(raw: &RawValue) -> serde_json::Result<Node> {
    let s = raw.get().trim();
    match s.as_bytes().first() {
        Some(b'{') => {
            let m: OrderedMap = serde_json::from_str(s)?;
            let mut members = Vec::with_capacity(m.0.len());
            for (k, v) in m.0 {
                members.push((k, node_from_raw(v)?));
            }
            Ok(Node::Object(members))
        }
        Some(b'[') => {
            let items: Vec<&RawValue> = serde_json::from_str(s)?;
            items
                .into_iter()
                .map(node_from_raw)
                .collect::<serde_json::Result<_>>()
                .map(Node::Array)
        }
        _ => Ok(Node::Scalar(s.to_string())),
    }
}

fn render(node: &Node, indent: &str, depth: usize, out: &mut String) {
    let pad = |out: &mut String, d: usize| {
        for _ in 0..d {
            out.push_str(indent);
        }
    };
    match node {
        Node::Scalar(s) => out.push_str(s),
        Node::Array(items) if items.is_empty() => out.push_str("[]"),
        Node::Object(members) if members.is_empty() => out.push_str("{}"),
        Node::Array(items) => {
            out.push_str("[\n");
            for (i, it) in items.iter().enumerate() {
                pad(out, depth + 1);
                render(it, indent, depth + 1, out);
                out.push_str(if i + 1 < items.len() { ",\n" } else { "\n" });
            }
            pad(out, depth);
            out.push(']');
        }
        Node::Object(members) => {
            out.push_str("{\n");
            for (i, (k, v)) in members.iter().enumerate() {
                pad(out, depth + 1);
                out.push_str(&serde_json::to_string(k).unwrap_or_default());
                out.push_str(": ");
                render(v, indent, depth + 1, out);
                out.push_str(if i + 1 < members.len() { ",\n" } else { "\n" });
            }
            pad(out, depth);
            out.push('}');
        }
    }
}

pub(crate) fn node_to_value(node: &Node) -> Value {
    let mut s = String::new();
    render(node, "", 0, &mut s);
    serde_json::from_str(&s).unwrap_or(Value::Null)
}

pub(crate) fn node_from_value(value: &Value) -> Node {
    parse_node(&value.to_string()).unwrap_or_else(|_| Node::Scalar("null".to_string()))
}

/// A JSON(C) object file edited in place: member order, scalars, and indentation are kept.
pub(crate) struct JsonObjectFile {
    pub(crate) members: Vec<(String, Node)>,
    indent: String,
    trailing_newline: bool,
    /// The source had comments, which [`JsonObjectFile::render`] does not write back.
    pub(crate) drops_comments: bool,
}

impl JsonObjectFile {
    /// Parses `text` (blank or missing text is an empty object).
    pub(crate) fn parse(text: Option<&str>) -> std::result::Result<Self, String> {
        let Some(text) = text.filter(|t| !t.trim().is_empty()) else {
            return Ok(Self {
                members: Vec::new(),
                indent: "  ".to_string(),
                trailing_newline: true,
                drops_comments: false,
            });
        };
        let (strict, drops_comments) = jsonc_to_json(text)?;
        let root =
            parse_node(&strict).map_err(|e| format!("it is not valid JSON or JSONC ({e})"))?;
        match root {
            Node::Object(members) => Ok(Self {
                members,
                indent: detect_indent(&strict),
                trailing_newline: text.ends_with('\n'),
                drops_comments,
            }),
            _ => Err("the top-level value is not a JSON object".to_string()),
        }
    }

    pub(crate) fn render(&self) -> String {
        let mut s = String::new();
        render(&Node::Object(self.members.clone()), &self.indent, 0, &mut s);
        if self.trailing_newline {
            s.push('\n');
        }
        s
    }
}

/// The value under `key` in `members`, appending `key: default` when it is missing.
pub(crate) fn member_or_insert<'a>(
    members: &'a mut Vec<(String, Node)>,
    key: &str,
    default: Node,
) -> &'a mut Node {
    let i = match members.iter().rposition(|(k, _)| k == key) {
        Some(i) => i,
        None => {
            members.push((key.to_string(), default));
            members.len() - 1
        }
    };
    &mut members[i].1
}

fn detect_indent(text: &str) -> String {
    for line in text.lines().skip(1) {
        if line.trim().is_empty() {
            continue;
        }
        let ws: String = line
            .chars()
            .take_while(|c| *c == ' ' || *c == '\t')
            .collect();
        if ws.starts_with('\t') {
            return "\t".to_string();
        }
        if !ws.is_empty() {
            return ws;
        }
    }
    "  ".to_string()
}

fn json_str(s: &str) -> Node {
    Node::Scalar(serde_json::to_string(s).unwrap_or_default())
}

fn server_entry_node_with_spec(command: &str, spec: JsonServerSpec) -> Node {
    match spec.format {
        JsonEntryFormat::CommandArgs { include_stdio_type } => {
            let mut fields = Vec::with_capacity(3);
            if include_stdio_type {
                fields.push(("type".to_string(), json_str("stdio")));
            }
            fields.push(("command".to_string(), json_str(command)));
            fields.push(("args".to_string(), Node::Array(vec![json_str("mcp")])));
            Node::Object(fields)
        }
        JsonEntryFormat::OpenCodeLocal => Node::Object(vec![
            ("type".to_string(), json_str("local")),
            (
                "command".to_string(),
                Node::Array(vec![json_str(command), json_str("mcp")]),
            ),
            ("enabled".to_string(), Node::Scalar("true".to_string())),
        ]),
    }
}

fn update_entry_node_with_spec(node: &mut Node, command: &str, spec: JsonServerSpec) {
    match node {
        // Keep keys such as `env` / `environment`; replace only the managed fields.
        Node::Object(entry) => {
            let updates: Vec<(&str, Node)> = match spec.format {
                JsonEntryFormat::CommandArgs { include_stdio_type } => {
                    let mut u = Vec::with_capacity(3);
                    if include_stdio_type {
                        u.push(("type", json_str("stdio")));
                    }
                    u.push(("command", json_str(command)));
                    u.push(("args", Node::Array(vec![json_str("mcp")])));
                    u
                }
                JsonEntryFormat::OpenCodeLocal => vec![
                    ("type", json_str("local")),
                    (
                        "command",
                        Node::Array(vec![json_str(command), json_str("mcp")]),
                    ),
                    ("enabled", Node::Scalar("true".to_string())),
                ],
            };
            for (key, val) in updates {
                match entry.iter().rposition(|(k, _)| k == key) {
                    Some(e) => entry[e].1 = val,
                    None => entry.push((key.to_string(), val)),
                }
            }
        }
        other => *other = server_entry_node_with_spec(command, spec),
    }
}

fn manual_json_hint(op: Op, command: &str, spec: JsonServerSpec) -> String {
    let key = spec.container_key;
    match op {
        Op::Install => match spec.format {
            JsonEntryFormat::CommandArgs {
                include_stdio_type: true,
            } => format!(
                "To register the server by hand, add this inside \"{key}\":\n  \"xcloom\": {{ \"type\": \"stdio\", \"command\": {}, \"args\": [\"mcp\"] }}",
                serde_json::to_string(command).unwrap_or_default()
            ),
            JsonEntryFormat::CommandArgs {
                include_stdio_type: false,
            } => format!(
                "To register the server by hand, add this inside \"{key}\":\n  \"xcloom\": {{ \"command\": {}, \"args\": [\"mcp\"] }}",
                serde_json::to_string(command).unwrap_or_default()
            ),
            JsonEntryFormat::OpenCodeLocal => format!(
                "To register the server by hand, add this inside \"{key}\":\n  \"xcloom\": {{ \"type\": \"local\", \"command\": [{}, \"mcp\"], \"enabled\": true }}",
                serde_json::to_string(command).unwrap_or_default()
            ),
        },
        Op::Uninstall => {
            format!("To unregister by hand, delete the \"xcloom\" entry inside \"{key}\".")
        }
    }
}

fn entry_matches_with_spec(entry: &Node, command: &str, spec: JsonServerSpec) -> bool {
    let v = node_to_value(entry);
    match spec.format {
        JsonEntryFormat::CommandArgs { include_stdio_type } => {
            let type_ok = !include_stdio_type || v["type"].as_str() == Some("stdio");
            type_ok && v["command"].as_str() == Some(command) && v["args"] == json!(["mcp"])
        }
        JsonEntryFormat::OpenCodeLocal => {
            v["type"].as_str() == Some("local")
                && v["command"] == json!([command, "mcp"])
                && v["enabled"].as_bool() == Some(true)
        }
    }
}

#[cfg(test)]
fn edit_json(original: Option<&str>, op: Op, command: &str, display: &str) -> Result<Edit> {
    edit_json_with_spec(original, op, command, display, MCP_SERVERS_SPEC)
}

fn edit_json_with_spec(
    original: Option<&str>,
    op: Op,
    command: &str,
    display: &str,
    spec: JsonServerSpec,
) -> Result<Edit> {
    let container_key = spec.container_key;
    let text = match original {
        Some(t) if !t.trim().is_empty() => t,
        _ => {
            return Ok(match op {
                Op::Uninstall => Edit::NotPresent,
                Op::Install => {
                    let mut root_members = Vec::with_capacity(2);
                    if let Some(schema) = spec.default_schema {
                        root_members.push(("$schema".to_string(), json_str(schema)));
                    }
                    root_members.push((
                        container_key.to_string(),
                        Node::Object(vec![(
                            SERVER_NAME.to_string(),
                            server_entry_node_with_spec(command, spec),
                        )]),
                    ));
                    let root = Node::Object(root_members);
                    let mut s = String::new();
                    render(&root, "  ", 0, &mut s);
                    s.push('\n');
                    Edit::Write {
                        text: s,
                        status: if original.is_some() {
                            "updated"
                        } else {
                            "created"
                        },
                        drops_comments: false,
                    }
                }
            });
        }
    };
    let refuse = |why: String| {
        anyhow!(
            "cannot {} {display}: {why}. xcloom left the file unchanged.\n{}",
            op.verb(),
            manual_json_hint(op, command, spec)
        )
    };
    let mut doc = JsonObjectFile::parse(Some(text)).map_err(&refuse)?;
    let before = doc.render();
    let members = &mut doc.members;
    let servers_idx = members.iter().rposition(|(k, _)| k == container_key);
    match op {
        Op::Install => {
            match servers_idx {
                None => members.push((
                    container_key.to_string(),
                    Node::Object(vec![(
                        SERVER_NAME.to_string(),
                        server_entry_node_with_spec(command, spec),
                    )]),
                )),
                Some(i) => {
                    let Node::Object(servers) = &mut members[i].1 else {
                        return Err(refuse(format!("\"{container_key}\" is not a JSON object")));
                    };
                    match servers.iter().rposition(|(k, _)| k == SERVER_NAME) {
                        Some(j) if entry_matches_with_spec(&servers[j].1, command, spec) => {
                            return Ok(Edit::Unchanged)
                        }
                        Some(j) => update_entry_node_with_spec(&mut servers[j].1, command, spec),
                        None => servers.push((
                            SERVER_NAME.to_string(),
                            server_entry_node_with_spec(command, spec),
                        )),
                    }
                }
            }
            if let Some(schema) = spec.default_schema
                && !members.iter().any(|(k, _)| k == "$schema")
            {
                members.insert(0, ("$schema".to_string(), json_str(schema)));
            }
        }
        Op::Uninstall => {
            let Some(i) = servers_idx else {
                return Ok(Edit::NotPresent);
            };
            let Node::Object(servers) = &mut members[i].1 else {
                return Err(refuse(format!("\"{container_key}\" is not a JSON object")));
            };
            let before = servers.len();
            servers.retain(|(k, _)| k != SERVER_NAME);
            if servers.len() == before {
                return Ok(Edit::NotPresent);
            }
        }
    }
    let s = doc.render();
    if s == before {
        return Ok(Edit::Unchanged);
    }
    Ok(Edit::Write {
        text: s,
        status: match op {
            Op::Install => "updated",
            Op::Uninstall => "removed",
        },
        drops_comments: doc.drops_comments,
    })
}

/// Strict JSON for a JSONC document, and whether it had comments. Comments become spaces
/// (newlines stay, so parse errors keep their line numbers) and trailing commas are dropped.
fn jsonc_to_json(text: &str) -> std::result::Result<(String, bool), String> {
    let b = text.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut has_comments = false;
    let mut in_string = false;
    // Position in `out` of the last comma seen outside strings with only blanks after it.
    let mut open_comma: Option<usize> = None;
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if in_string {
            out.push(c);
            if c == b'\\' && i + 1 < b.len() {
                out.push(b[i + 1]);
                i += 2;
                continue;
            }
            in_string = c != b'"';
            i += 1;
            continue;
        }
        match (c, b.get(i + 1)) {
            (b'/', Some(b'/')) => {
                has_comments = true;
                while i < b.len() && b[i] != b'\n' {
                    out.push(b' ');
                    i += 1;
                }
            }
            (b'/', Some(b'*')) => {
                has_comments = true;
                let Some(len) = text[i + 2..].find("*/") else {
                    let line = text[..i].matches('\n').count() + 1;
                    return Err(format!(
                        "a /* comment that starts on line {line} is not closed"
                    ));
                };
                for &x in &b[i..i + 2 + len + 2] {
                    out.push(if x == b'\n' { b'\n' } else { b' ' });
                }
                i += 2 + len + 2;
            }
            (b'}' | b']', _) => {
                if let Some(p) = open_comma.take() {
                    out[p] = b' ';
                }
                out.push(c);
                i += 1;
            }
            (b',', _) => {
                open_comma = Some(out.len());
                out.push(c);
                i += 1;
            }
            _ => {
                if !c.is_ascii_whitespace() {
                    open_comma = None;
                    in_string = c == b'"';
                }
                out.push(c);
                i += 1;
            }
        }
    }
    // Only ASCII bytes were replaced, so the text is still UTF-8.
    let strict = String::from_utf8(out).map_err(|e| e.to_string())?;
    Ok((strict, has_comments))
}

// ---------------------------------------------------------------------------
// TOML (Codex `config.toml`)
// ---------------------------------------------------------------------------

fn toml_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\u{:04X}", c as u32))
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn codex_block(command: &str) -> String {
    format!(
        "[mcp_servers.{SERVER_NAME}]\ncommand = {}\nargs = [\"mcp\"]\n",
        toml_str(command)
    )
}

fn manual_toml_hint(op: Op, command: &str) -> String {
    match op {
        Op::Install => format!(
            "To register the server by hand, add this table:\n{}",
            codex_block(command)
        ),
        Op::Uninstall => {
            format!("To unregister by hand, delete the [mcp_servers.{SERVER_NAME}] table.")
        }
    }
}

fn toml_entry_matches(item: &toml_edit::Item, command: &str) -> bool {
    let Some(t) = item.as_table_like() else {
        return false;
    };
    let cmd_ok = t.get("command").and_then(|i| i.as_str()) == Some(command);
    let args_ok = t
        .get("args")
        .and_then(|i| i.as_array())
        .map(|a| a.iter().map(|v| v.as_str()).collect::<Vec<_>>() == vec![Some("mcp")])
        .unwrap_or(false);
    cmd_ok && args_ok
}

/// `(key path, byte offset of the "[" of the header)` for every `[table]` / `[[array]]` header.
fn collect_headers(
    t: &toml_edit::Table,
    path: &mut Vec<String>,
    out: &mut Vec<(Vec<String>, usize)>,
) {
    for (k, item) in t.iter() {
        path.push(k.to_string());
        match item {
            toml_edit::Item::Table(sub) => {
                if !sub.is_dotted()
                    && !sub.is_implicit()
                    && let Some(sp) = sub.span()
                {
                    out.push((path.clone(), sp.start));
                }
                collect_headers(sub, path, out);
            }
            toml_edit::Item::ArrayOfTables(arr) => {
                for sub in arr.iter() {
                    if let Some(sp) = sub.span() {
                        out.push((path.clone(), sp.start));
                    }
                    collect_headers(sub, path, out);
                }
            }
            _ => {}
        }
        path.pop();
    }
}

fn line_start(text: &str, pos: usize) -> usize {
    text[..pos].rfind('\n').map(|i| i + 1).unwrap_or(0)
}

fn line_end_incl(text: &str, pos: usize) -> usize {
    text[pos..]
        .find('\n')
        .map(|i| pos + i + 1)
        .unwrap_or(text.len())
}

fn parse_toml(
    text: &str,
) -> std::result::Result<toml_edit::Document<String>, toml_edit::TomlError> {
    text.parse::<toml_edit::Document<String>>()
}

fn edit_codex_toml(original: Option<&str>, op: Op, command: &str, display: &str) -> Result<Edit> {
    let text = match original {
        Some(t) => t,
        None => {
            return Ok(match op {
                Op::Install => Edit::Write {
                    text: codex_block(command),
                    status: "created",
                    drops_comments: false,
                },
                Op::Uninstall => Edit::NotPresent,
            })
        }
    };
    let refuse = |why: String| {
        anyhow!(
            "cannot {} {display}: {why}. xcloom left the file unchanged.\n{}",
            op.verb(),
            manual_toml_hint(op, command)
        )
    };
    let doc = parse_toml(text).map_err(|e| refuse(format!("it is not valid TOML:\n{e}")))?;
    let root = doc.as_table();
    let servers = root.get("mcp_servers");
    if let Some(s) = servers
        && !s.is_table_like()
    {
        return Err(refuse("`mcp_servers` is not a table".to_string()));
    }
    let entry = servers
        .and_then(|s| s.as_table_like())
        .and_then(|t| t.get(SERVER_NAME));

    let new_text = match (op, entry) {
        (Op::Install, None) => {
            let mut s = text.to_string();
            if !s.is_empty() && !s.ends_with('\n') {
                s.push('\n');
            }
            if !s.trim().is_empty() {
                s.push('\n');
            }
            s.push_str(&codex_block(command));
            s
        }
        (Op::Install, Some(item)) if toml_entry_matches(item, command) => return Ok(Edit::Unchanged),
        (Op::Install, Some(toml_edit::Item::Table(t))) if !t.is_dotted() && t.span().is_some() => {
            let header = t.span().unwrap_or_default();
            if !text[header.start..].starts_with('[') {
                return Err(refuse("could not locate the [mcp_servers.xcloom] header".to_string()));
            }
            let insert_at = line_end_incl(text, header.end.min(text.len()));
            let mut edits: Vec<(usize, usize, String)> = Vec::new();
            let mut inserts = String::new();
            for (key, literal) in [("command", toml_str(command)), ("args", "[\"mcp\"]".to_string())] {
                match t.get(key) {
                    Some(toml_edit::Item::Value(v)) => {
                        let sp = v
                            .span()
                            .ok_or_else(|| refuse(format!("could not locate `{key}` in the xcloom table")))?;
                        edits.push((sp.start, sp.end, literal));
                    }
                    None => inserts.push_str(&format!("{key} = {literal}\n")),
                    Some(_) => return Err(refuse(format!("`{key}` in the xcloom table is not a plain value"))),
                }
            }
            if !inserts.is_empty() {
                edits.push((insert_at, insert_at, inserts));
            }
            edits.sort_by_key(|e| std::cmp::Reverse(e.0));
            let mut s = text.to_string();
            for (a, b, rep) in edits {
                s.replace_range(a..b, &rep);
            }
            s
        }
        (Op::Install, Some(_)) => {
            return Err(refuse(
                "the xcloom server is defined inline or with dotted keys, which xcloom does not rewrite".to_string(),
            ))
        }
        (Op::Uninstall, None) => return Ok(Edit::NotPresent),
        (Op::Uninstall, Some(toml_edit::Item::Table(t))) if !t.is_dotted() && t.span().is_some() => {
            let mut headers = Vec::new();
            collect_headers(root, &mut Vec::new(), &mut headers);
            headers.sort_by_key(|h| h.1);
            let prefix = ["mcp_servers".to_string(), SERVER_NAME.to_string()];
            let mut ranges = Vec::new();
            for (i, (path, start)) in headers.iter().enumerate() {
                if !path.starts_with(&prefix) {
                    continue;
                }
                if !text[*start..].starts_with('[') {
                    return Err(refuse("could not locate the [mcp_servers.xcloom] header".to_string()));
                }
                let begin = line_start(text, *start);
                let mut end = headers.get(i + 1).map(|h| line_start(text, h.1)).unwrap_or(text.len());
                // Leave comments and blank lines that sit directly above the next header.
                let first_body = line_end_incl(text, *start);
                while end > first_body {
                    let prev = line_start(text, end - 1);
                    let line = text[prev..end].trim();
                    if line.is_empty() || line.starts_with('#') {
                        end = prev;
                    } else {
                        break;
                    }
                }
                ranges.push((begin, end));
            }
            ranges.sort_by_key(|r| std::cmp::Reverse(r.0));
            let mut s = text.to_string();
            for (a, b) in ranges {
                s.replace_range(a..b, "");
                // Collapse the blank line left behind at the cut.
                let mut a = a;
                while s[..a].ends_with("\n\n") && (a == s.len() || s[a..].starts_with('\n')) {
                    s.remove(a - 1);
                    a -= 1;
                }
                if a == s.len() {
                    while s.ends_with("\n\n") {
                        s.pop();
                    }
                }
            }
            s
        }
        (Op::Uninstall, Some(_)) => {
            return Err(refuse(
                "the xcloom server is defined inline or with dotted keys, which xcloom does not rewrite".to_string(),
            ))
        }
    };

    // Verify the edit before anything is written.
    let check = parse_toml(&new_text)
        .map_err(|e| refuse(format!("internal edit produced invalid TOML ({e})")))?;
    let after = check
        .as_table()
        .get("mcp_servers")
        .and_then(|s| s.as_table_like())
        .and_then(|t| t.get(SERVER_NAME));
    let ok = match op {
        Op::Install => after.is_some_and(|i| toml_entry_matches(i, command)),
        Op::Uninstall => after.is_none(),
    };
    if !ok {
        return Err(refuse("the edited file did not verify".to_string()));
    }
    Ok(Edit::Write {
        text: new_text,
        status: match op {
            Op::Install => "updated",
            Op::Uninstall => "removed",
        },
        drops_comments: false,
    })
}

// ---------------------------------------------------------------------------
// Backup + atomic write
// ---------------------------------------------------------------------------

#[cfg(unix)]
fn mode_of(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o7777
}

#[cfg(not(unix))]
fn mode_of(_meta: &fs::Metadata) -> u32 {
    0o644
}

fn create_new_with_mode(path: &Path, mode: u32) -> std::io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    let f = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // The umask may have narrowed the requested bits; set them exactly.
        f.set_permissions(fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    Ok(f)
}

fn write_backup(target: &Path, bytes: &[u8], mode: u32) -> Result<PathBuf> {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    for n in 0..1000u32 {
        let cand = if n == 0 {
            target.with_file_name(format!("{name}.xcloom-backup-{secs}"))
        } else {
            target.with_file_name(format!("{name}.xcloom-backup-{secs}.{n}"))
        };
        match create_new_with_mode(&cand, mode) {
            Ok(mut f) => {
                f.write_all(bytes)?;
                crate::durable::sync_to_disk(&f)?;
                return Ok(cand);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e).with_context(|| format!("writing backup {}", cand.display())),
        }
    }
    bail!(
        "could not choose a backup file name next to {}",
        target.display()
    )
}

fn write_atomically(
    target: &Target,
    original: Option<&str>,
    body: &str,
) -> Result<Option<PathBuf>> {
    write_file_atomically(
        &target.base,
        &target.segs(),
        target.new_mode,
        original,
        body,
    )
}

/// Backs up the current file `base/segs...` (if any), then replaces it atomically (temp file,
/// fsync, rename) unless it changed since `original` was read. A new file gets `new_mode`.
/// Returns the backup path.
pub(crate) fn write_file_atomically(
    base: &Path,
    segs: &[&str],
    new_mode: u32,
    original: Option<&str>,
    body: &str,
) -> Result<Option<PathBuf>> {
    let path = ensure_no_symlink_file_target(base, segs)?;
    if !base.exists() {
        fs::create_dir_all(base).with_context(|| format!("creating {}", base.display()))?;
    }
    let mut cur = base.to_path_buf();
    for seg in &segs[..segs.len().saturating_sub(1)] {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() || !m.is_dir() => {
                bail!(
                    "refusing non-directory or symlinked parent '{}'",
                    cur.display()
                )
            }
            Ok(_) => {}
            Err(_) => {
                fs::create_dir(&cur).with_context(|| format!("creating {}", cur.display()))?
            }
        }
    }
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("{} has no parent directory", path.display()))?
        .to_path_buf();

    let (mode, backup) = match original {
        Some(orig) => {
            let meta = fs::symlink_metadata(&path)?;
            if !meta.is_file() {
                bail!("refusing non-regular config target '{}'", path.display());
            }
            let mode = mode_of(&meta);
            // Inside a git work tree the backup goes to `.xcloom/backups/`, which ignores
            // itself: a copy next to the file (say `.claude/settings.local.json.xcloom-backup-*`)
            // could be staged by `git add -A` and leak the secrets the file holds.
            let backup = if base.ancestors().any(|d| d.join(".git").exists()) {
                xcloom_core::fs_safe::write_repo_backup(base, &path, orig.as_bytes())?
            } else {
                write_backup(&path, orig.as_bytes(), mode)?
            };
            (mode, Some(backup))
        }
        None => {
            if path.exists() {
                bail!(
                    "{} appeared while xcloom was editing it; run the command again",
                    path.display()
                );
            }
            (new_mode, None)
        }
    };

    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = parent.join(format!(".{file_name}.xcloom-tmp-{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let res = (|| -> Result<()> {
        let mut f = create_new_with_mode(&tmp, mode)?;
        f.write_all(body.as_bytes())?;
        crate::durable::sync_to_disk(&f)?;
        drop(f);
        // Another program (for example the client itself) may have rewritten the file
        // since it was read; never overwrite such a change.
        let now = fs::read_to_string(&path).ok();
        if now.as_deref() != original {
            bail!(
                "{} changed while xcloom was editing it; nothing was written, run the command again",
                path.display()
            );
        }
        fs::rename(&tmp, &path).with_context(|| format!("replacing {}", path.display()))?;
        if let Ok(dir) = fs::File::open(&parent) {
            let _ = crate::durable::sync_to_disk(&dir);
        }
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
        if let Some(b) = &backup {
            let _ = fs::remove_file(b);
        }
    }
    res.map(|_| backup)
}

/// The verb for a dry-run line: `created` -> `create`, `updated` -> `update`, `removed` -> `remove`.
pub(crate) fn dry_run_verb(status: &str) -> &str {
    match status {
        "created" => "create",
        "updated" => "update",
        "removed" => "remove",
        other => other,
    }
}

#[cfg(test)]
#[path = "install_tests.rs"]
mod tests;
