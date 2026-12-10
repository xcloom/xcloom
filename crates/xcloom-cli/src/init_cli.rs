//! Repository auto-detection and one-shot project setup (`xcloom init`).

use crate::devux;
use crate::doctor_cli::{collect_doctor_summary_for_init, detect_team_id_for_container};
use crate::mcp_server::install::{
    self as mcp_install, ConfigRequest as McpConfigRequest, Node as McpNode, Op as McpOp,
};
use crate::merge_cli;
use crate::output::CliError;
use crate::project_detect;
use crate::skill_cli::{
    execute_skill_install_with_home, skill_parent_dirs, SkillInstallOptions, SkillInstallSelection,
};
use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const XCLOOM_WORKFLOW_VERSION: &str = concat!("v", env!("CARGO_PKG_VERSION"));
const DEFAULT_CLOUD_URL: &str = "https://cloud.xcloom.dev";
pub(crate) const CLAUDE_POST_TOOL_USE_MATCHER: &str = "Edit|Write|MultiEdit";
/// Claude Code reads hooks from `.claude/settings.local.json` too and treats that file as
/// personal: `init` writes the hook there with this machine's absolute `xcloom` path and adds
/// the file to `.gitignore`, so the shared `.claude/settings.json` stays untouched.
pub(crate) const CLAUDE_LOCAL_SETTINGS: [&str; 2] = [".claude", "settings.local.json"];
const CLAUDE_SHARED_SETTINGS: [&str; 2] = [".claude", "settings.json"];
/// Hook commands written by earlier versions (into `.claude/settings.json`), replaced in place
/// when found in the local settings file.
const LEGACY_CLAUDE_POST_TOOL_USE_COMMANDS: &[&str] = &[
    "if [ -f .xcloom.json ]; then for x in \"$(command -v xcloom)\" \"$HOME/.local/bin/xcloom\" /opt/homebrew/bin/xcloom; do if [ -x \"$x\" ]; then \"$x\" hot --hook --quiet 2>/dev/null || true; break; fi; done; fi",
    "if [ -f .xcloom.json ]; then xcloom hot --hook --quiet 2>/dev/null || true; fi",
    "if [ -f .xcloom.json ]; then xcloom hot --reload --quiet 2>/dev/null || true; fi",
];

fn format_partial_hints_suffix(hints: &[project_detect::PartialContainerHint]) -> String {
    if hints.is_empty() {
        String::new()
    } else {
        format!(
            " ({})",
            hints
                .iter()
                .map(|h| h.message.as_str())
                .collect::<Vec<_>>()
                .join("; ")
        )
    }
}

fn sanitize_yaml_branch_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "HEAD"
        || trimmed.len() > 128
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'))
    {
        return None;
    }
    Some(trimmed.to_string())
}

fn detect_default_git_branch(repo_real: &Path) -> String {
    if let Ok(out) = Command::new("git")
        .args(["symbolic-ref", "--short", "refs/remotes/origin/HEAD"])
        .current_dir(repo_real)
        .output()
        && out.status.success()
    {
        let s = String::from_utf8_lossy(&out.stdout);
        let stripped = s.trim().strip_prefix("origin/").unwrap_or(s.trim());
        if let Some(branch) = sanitize_yaml_branch_name(stripped) {
            return branch;
        }
    }
    if let Ok(out) = Command::new("git")
        .args(["rev-parse", "--abbrev-ref", "HEAD"])
        .current_dir(repo_real)
        .output()
        && out.status.success()
    {
        let s = String::from_utf8_lossy(&out.stdout);
        if let Some(branch) = sanitize_yaml_branch_name(&s) {
            return branch;
        }
    }
    "main".to_string()
}

fn yaml_scalar(val: &str) -> String {
    let safe_bare = !val.is_empty()
        && val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'));
    if safe_bare {
        val.to_string()
    } else {
        let escaped = val.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    }
}

fn render_github_actions_workflow(version_tag: &str, scheme: &str, branch: &str) -> String {
    let branch_yaml = yaml_scalar(branch);
    let scheme_line = if scheme.trim().is_empty() {
        String::new()
    } else {
        format!("\n          scheme: {}", yaml_scalar(scheme.trim()))
    };
    format!(
        r#"name: XCLoom iOS Build

on:
  pull_request:
  push:
    branches: [{branch_yaml}]

permissions:
  contents: read
  id-token: write

jobs:
  ios-build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run Cached Remote iOS Build
        uses: xcloom/xcloom/deploy/github-actions/xcloom@{version_tag}
        with:
          url: {DEFAULT_CLOUD_URL}
          oidc: auto{scheme_line}
"#
    )
}

/// The hook command: `xcloom __agent-hook` through the given binary (quoted for `sh`), or the
/// bare `xcloom` when the running binary's path is unknown.
pub(crate) fn claude_hook_command(xcloom_exe: Option<&Path>) -> String {
    let exe = xcloom_exe.map_or_else(
        || "xcloom".to_string(),
        |p| p.to_string_lossy().into_owned(),
    );
    format!(
        "{} {}",
        sh_quote(&exe),
        crate::agent_hook_cli::AGENT_HOOK_SUBCOMMAND
    )
}

fn sh_quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'+'))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

/// True only for a hook command an XCLoom version wrote: `<path>/xcloom __agent-hook` (any
/// binary path, quoted or not) or one of the literal older commands. A user's own command that
/// happens to call xcloom (`./my.sh && xcloom hot --reload`) is never matched, so it is kept.
fn is_xcloom_hook_command(cmd: &str) -> bool {
    if LEGACY_CLAUDE_POST_TOOL_USE_COMMANDS.contains(&cmd) {
        return true;
    }
    match shlex::split(cmd).as_deref() {
        Some([bin, sub]) => {
            sub == crate::agent_hook_cli::AGENT_HOOK_SUBCOMMAND
                && Path::new(bin).file_name().is_some_and(|n| n == "xcloom")
        }
        _ => false,
    }
}

/// The shared `.claude/settings.json` already runs an XCLoom hook (written by an earlier
/// `init --claude-hook`); a second one in the local file would reload twice per edit.
pub(crate) fn shared_claude_settings_have_xcloom_hook(repo_real: &Path) -> bool {
    let Ok(Some(raw)) = devux::read_regular_file_no_symlinks(repo_real, &CLAUDE_SHARED_SETTINGS)
    else {
        return false;
    };
    let Ok(doc) = mcp_install::JsonObjectFile::parse(Some(&raw)) else {
        return false;
    };
    let v = mcp_install::node_to_value(&McpNode::Object(doc.members));
    v["hooks"]["PostToolUse"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|e| e["hooks"].as_array())
        .flatten()
        .filter_map(|h| h["command"].as_str())
        .any(is_xcloom_hook_command)
}

/// Non-destructively merges the Claude Code hooks running `command` into
/// `<repo>/.claude/settings.local.json`: `PostToolUse` (`matcher: "Edit|Write|MultiEdit"`, hot
/// reload plus unread device feedback) and `UserPromptSubmit` (unread device feedback only, local
/// files, no network), keeping every existing key (in order), hook event, and hook entry. An XCLoom hook already there (an older command, or the
/// same one through another binary path) is replaced in place, so re-running adds nothing.
/// A changed file is backed up and replaced atomically, like `xcloom mcp install` does.
pub(crate) fn install_claude_hooks(repo_real: &Path, command: &str) -> Result<ClaudeHookWrite> {
    let segs = CLAUDE_LOCAL_SETTINGS;
    let settings_path = repo_real.join(segs[0]).join(segs[1]);
    let invalid = |why: String| {
        CliError::err(
            "invalid_claude_settings",
            format!(
                "{} {why}; fix it, or rerun `xcloom init` with --skip-claude-hook",
                settings_path.display()
            ),
        )
    };
    let original = devux::read_regular_file_no_symlinks(repo_real, &segs)?;
    let mut doc = mcp_install::JsonObjectFile::parse(original.as_deref())
        .map_err(|e| invalid(format!("cannot be read: {e}")))?;

    let McpNode::Object(hooks) =
        mcp_install::member_or_insert(&mut doc.members, "hooks", McpNode::Object(Vec::new()))
    else {
        return Err(invalid("has a non-object \"hooks\" field".into()));
    };
    for (event, matcher) in [
        ("PostToolUse", Some(CLAUDE_POST_TOOL_USE_MATCHER)),
        ("UserPromptSubmit", None),
    ] {
        let McpNode::Array(entries) =
            mcp_install::member_or_insert(hooks, event, McpNode::Array(Vec::new()))
        else {
            return Err(invalid(format!("has a non-array \"hooks.{event}\" field")));
        };
        merge_xcloom_hook_entry(entries, matcher, command);
    }

    let body = doc.render();
    let changed = original.as_deref() != Some(body.as_str());
    let backup = if changed {
        mcp_install::write_file_atomically(repo_real, &segs, 0o644, original.as_deref(), &body)?
    } else {
        None
    };
    Ok(ClaudeHookWrite {
        path: settings_path,
        backup,
        changed,
        dropped_comments: doc.drops_comments && changed,
    })
}

/// Put `command` in the XCLoom entry of one hook event: replace an XCLoom command already there
/// (another binary path or an older command) in place, else append an entry (with `matcher`
/// when the event takes one). Other entries are kept as they are.
fn merge_xcloom_hook_entry(entries: &mut Vec<McpNode>, matcher: Option<&str>, command: &str) {
    let mut already_present = false;
    for entry in entries.iter_mut() {
        let mut v = mcp_install::node_to_value(entry);
        let mut changed = false;
        for h in v
            .get_mut("hooks")
            .and_then(Value::as_array_mut)
            .into_iter()
            .flatten()
        {
            let Some(cmd) = h.get("command").and_then(Value::as_str) else {
                continue;
            };
            if !is_xcloom_hook_command(cmd) {
                continue;
            }
            already_present = true;
            if cmd != command {
                h["command"] = json!(command);
                changed = true;
            }
        }
        if changed {
            *entry = mcp_install::node_from_value(&v);
        }
    }
    if !already_present {
        let mut entry = json!({ "hooks": [{ "type": "command", "command": command }] });
        if let Some(m) = matcher {
            entry["matcher"] = json!(m);
        }
        entries.push(mcp_install::node_from_value(&entry));
    }
}

/// Where `install_claude_hooks` wrote.
#[derive(Debug)]
pub(crate) struct ClaudeHookWrite {
    pub(crate) path: PathBuf,
    /// The previous file, when it existed and changed.
    pub(crate) backup: Option<PathBuf>,
    /// The file changed (false on a re-run).
    pub(crate) changed: bool,
    /// The previous file had comments, which the new file does not keep.
    pub(crate) dropped_comments: bool,
}

/// Options for `xcloom init`.
pub(crate) struct InitOptions {
    pub(crate) github_actions: bool,
    pub(crate) force: bool,
    pub(crate) lsp: bool,
    pub(crate) merge_drivers: bool,
    pub(crate) scheme: Option<String>,
    pub(crate) no_generate: bool,
    pub(crate) json: bool,
}

/// Optional extra flags for `xcloom init` (kept separate from `InitOptions` so existing
/// `InitOptions` struct-literal callers compile cleanly while one-shot flags are wired in `main.rs`).
#[derive(clap::Args, Debug, Clone, Default)]
pub(crate) struct InitHookArgs {
    /// Do not add the Claude Code hot-reload hook to .claude/settings.local.json (added by default when Claude Code is installed)
    #[arg(long = "skip-claude-hook")]
    pub(crate) skip_claude_hook: bool,
    /// Add the Claude Code hook even when Claude Code is not detected (older spelling, kept for scripts)
    #[arg(long = "claude-hook", hide = true)]
    pub(crate) claude_hook: bool,
    /// Copy the agent skills into the repository (.claude/skills, .agents/skills, ...) instead of your home directory
    #[arg(long = "repo-skills")]
    pub(crate) repo_skills: bool,
    /// Preview planned setup actions without writing files or running doctor
    #[arg(long = "dry-run")]
    pub(crate) dry_run: bool,
    /// Do not set up the .pbxproj and .xcstrings Git merge drivers (set up by default in .git/config and .git/info/attributes, which git does not track)
    #[arg(long = "skip-merge-drivers")]
    pub(crate) skip_merge_drivers: bool,
    /// Skip registering the XCLoom MCP server in repository editor configs
    #[arg(long = "skip-mcp")]
    pub(crate) skip_mcp: bool,
    /// Skip installing the bundled XCLoom agent skills
    #[arg(long = "skip-skill")]
    pub(crate) skip_skill: bool,
    /// Skip running the environment health summary at the end of init
    #[arg(long = "skip-doctor")]
    pub(crate) skip_doctor: bool,
    /// Comma-separated MCP clients to configure in the repository (claude, codex, antigravity, cursor, opencode, zed, vscode, windsurf, all; default: claude plus clients whose config folder the repository already has)
    #[arg(long = "mcp-clients", value_name = "CLIENTS")]
    pub(crate) mcp_clients: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InitMcpClient {
    Claude,
    Codex,
    Antigravity,
    Cursor,
    OpenCode,
    Zed,
    Vscode,
    Windsurf,
}

impl InitMcpClient {
    fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Antigravity => "antigravity",
            Self::Cursor => "cursor",
            Self::OpenCode => "opencode",
            Self::Zed => "zed",
            Self::Vscode => "vscode",
            Self::Windsurf => "windsurf",
        }
    }

    fn all() -> Vec<Self> {
        vec![
            Self::Claude,
            Self::Codex,
            Self::Antigravity,
            Self::Cursor,
            Self::OpenCode,
            Self::Zed,
            Self::Vscode,
            Self::Windsurf,
        ]
    }
}

fn parse_mcp_clients_arg(raw: &str) -> Result<Vec<InitMcpClient>> {
    let mut out = Vec::new();
    for tok in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let low = tok.to_ascii_lowercase();
        if low == "all" {
            for c in InitMcpClient::all() {
                if !out.contains(&c) {
                    out.push(c);
                }
            }
            continue;
        }
        let client = match low.as_str() {
            "claude" | "claude-code" => InitMcpClient::Claude,
            "codex" => InitMcpClient::Codex,
            "antigravity" | "agy" => InitMcpClient::Antigravity,
            "cursor" => InitMcpClient::Cursor,
            "opencode" | "open-code" => InitMcpClient::OpenCode,
            "zed" => InitMcpClient::Zed,
            "vscode" | "vs-code" | "code" => InitMcpClient::Vscode,
            "windsurf" => InitMcpClient::Windsurf,
            other => {
                return Err(CliError::err(
                    "invalid_mcp_client",
                    format!(
                        "unknown MCP client '{other}' in --mcp-clients (expected claude, codex, antigravity, cursor, opencode, zed, vscode, windsurf, or all)"
                    ),
                ));
            }
        };
        if !out.contains(&client) {
            out.push(client);
        }
    }
    if out.is_empty() {
        out.push(InitMcpClient::Claude);
    }
    Ok(out)
}

fn find_executable_on_path(tool: &str, path_env: Option<&std::ffi::OsStr>) -> bool {
    let Some(pv) = path_env else {
        return false;
    };
    for dir in std::env::split_paths(pv) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let cand = dir.join(tool);
        if let Ok(meta) = fs::metadata(&cand)
            && meta.is_file()
        {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if meta.permissions().mode() & 0o111 != 0 {
                    return true;
                }
            }
            #[cfg(not(unix))]
            {
                return true;
            }
        }
    }
    false
}

fn detect_repo_mcp_clients_with(
    repo_real: &Path,
    home_dir: Option<&Path>,
    antigravity_app_dirs: &[&Path],
    cursor_app_dirs: &[&Path],
    codex_home_dir: Option<&Path>,
    path_env: Option<&std::ffi::OsStr>,
) -> Vec<InitMcpClient> {
    let mut clients = vec![InitMcpClient::Claude];
    for (dir_name, client) in [
        (".codex", InitMcpClient::Codex),
        (".antigravity", InitMcpClient::Antigravity),
        (".gemini", InitMcpClient::Antigravity),
        (".cursor", InitMcpClient::Cursor),
        (".opencode", InitMcpClient::OpenCode),
        (".zed", InitMcpClient::Zed),
        (".vscode", InitMcpClient::Vscode),
        (".windsurf", InitMcpClient::Windsurf),
    ] {
        if repo_real.join(dir_name).is_dir() && !clients.contains(&client) {
            clients.push(client);
        }
    }
    if repo_real.join("opencode.json").is_file() && !clients.contains(&InitMcpClient::OpenCode) {
        clients.push(InitMcpClient::OpenCode);
    }
    if !clients.contains(&InitMcpClient::Codex) {
        let codex_installed = codex_home_dir.is_some_and(Path::is_dir)
            || home_dir.is_some_and(|h| h.join(".codex").is_dir())
            || find_executable_on_path("codex", path_env);
        if codex_installed {
            clients.push(InitMcpClient::Codex);
        }
    }
    if !clients.contains(&InitMcpClient::Antigravity) {
        let agy_installed = antigravity_app_dirs.iter().any(|p| p.is_dir())
            || home_dir.is_some_and(|h| {
                h.join(".gemini").join("config").is_dir()
                    || h.join(".gemini").join("antigravity").is_dir()
            })
            || find_executable_on_path("agy", path_env)
            || find_executable_on_path("antigravity", path_env);
        if agy_installed {
            clients.push(InitMcpClient::Antigravity);
        }
    }
    if !clients.contains(&InitMcpClient::Cursor) {
        let cursor_installed = cursor_app_dirs.iter().any(|p| p.is_dir())
            || home_dir.is_some_and(|h| h.join(".cursor").is_dir())
            || find_executable_on_path("cursor", path_env);
        if cursor_installed {
            clients.push(InitMcpClient::Cursor);
        }
    }
    if !clients.contains(&InitMcpClient::OpenCode) {
        let opencode_installed = home_dir
            .is_some_and(|h| h.join(".config").join("opencode").is_dir())
            || find_executable_on_path("opencode", path_env);
        if opencode_installed {
            clients.push(InitMcpClient::OpenCode);
        }
    }
    clients
}

/// What `init` reads from the machine: the home directory, `PATH`, `CODEX_HOME`, the
/// Applications folders, the agent running this command, and the running `xcloom` binary.
/// Tests build their own; [`InitEnv::from_process`] reads the real ones, and none under
/// `cargo test`, so tests never see the developer's tools or write into their home.
#[derive(Debug, Clone, Default)]
pub(crate) struct InitEnv {
    pub(crate) home: Option<PathBuf>,
    pub(crate) path_env: Option<std::ffi::OsString>,
    pub(crate) codex_home: Option<PathBuf>,
    pub(crate) applications: Vec<PathBuf>,
    /// The coding agent that runs this command, from [`detect_current_agent`].
    pub(crate) current_agent: Option<InitMcpClient>,
    pub(crate) xcloom_exe: Option<PathBuf>,
}

/// Variables coding agents set in the environment of the shell commands they run, each checked
/// in the agent's own shipped code: Claude Code `CLAUDECODE=1`, Codex `CODEX_THREAD_ID`, the
/// Cursor agent terminal `CURSOR_AGENT=1`, opencode `OPENCODE=1`, Antigravity
/// `ANTIGRAVITY_CONVERSATION_ID`. The first one set wins.
const AGENT_ENV_MARKERS: &[(&str, Option<&str>, InitMcpClient)] = &[
    ("CLAUDECODE", Some("1"), InitMcpClient::Claude),
    ("CODEX_THREAD_ID", None, InitMcpClient::Codex),
    ("CURSOR_AGENT", Some("1"), InitMcpClient::Cursor),
    ("OPENCODE", Some("1"), InitMcpClient::OpenCode),
    (
        "ANTIGRAVITY_CONVERSATION_ID",
        None,
        InitMcpClient::Antigravity,
    ),
];

/// The agent running this command, from [`AGENT_ENV_MARKERS`] read through `var` (a marker
/// without a required value counts when it is set and not empty).
pub(crate) fn detect_current_agent(
    var: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Option<InitMcpClient> {
    AGENT_ENV_MARKERS
        .iter()
        .find(|(name, want, _)| {
            var(name).is_some_and(|v| match want {
                Some(w) => v == *w,
                None => !v.is_empty(),
            })
        })
        .map(|(_, _, agent)| *agent)
}

impl InitEnv {
    pub(crate) fn from_process() -> Self {
        if xcloom_core::config::is_cargo_test_process() {
            return Self::default();
        }
        let home = xcloom_core::config::home_dir();
        let applications = if cfg!(target_os = "macos") {
            vec![PathBuf::from("/Applications"), home.join("Applications")]
        } else {
            Vec::new()
        };
        Self {
            path_env: std::env::var_os("PATH"),
            codex_home: std::env::var_os("CODEX_HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from),
            applications,
            current_agent: detect_current_agent(|k| std::env::var_os(k)),
            xcloom_exe: std::env::current_exe().ok(),
            home: Some(home),
        }
    }

    /// Claude Code runs this command or has a folder in the repository or the home directory.
    /// Only then does `init` write `.claude/settings.local.json` or `~/.claude/skills`.
    fn claude_present(&self, repo_real: &Path) -> bool {
        self.current_agent == Some(InitMcpClient::Claude)
            || repo_real.join(".claude").is_dir()
            || self
                .home
                .as_deref()
                .is_some_and(|h| h.join(".claude").is_dir())
    }
}

/// Agents installed on this machine or configured in the repository, Claude Code first.
fn detect_agents(repo_real: &Path, env: &InitEnv) -> Vec<InitMcpClient> {
    let agy_apps: Vec<PathBuf> = env
        .applications
        .iter()
        .map(|a| a.join("Antigravity.app"))
        .collect();
    let cursor_apps: Vec<PathBuf> = env
        .applications
        .iter()
        .map(|a| a.join("Cursor.app"))
        .collect();
    let agy: Vec<&Path> = agy_apps.iter().map(PathBuf::as_path).collect();
    let cursor: Vec<&Path> = cursor_apps.iter().map(PathBuf::as_path).collect();
    let mut agents = detect_repo_mcp_clients_with(
        repo_real,
        env.home.as_deref(),
        &agy,
        &cursor,
        env.codex_home.as_deref(),
        env.path_env.as_deref(),
    );
    if !env.claude_present(repo_real) {
        agents.retain(|c| *c != InitMcpClient::Claude);
    }
    if let Some(current) = env.current_agent
        && !agents.contains(&current)
    {
        agents.insert(0, current);
    }
    agents
}

/// MCP clients `init` registers in the repository by default: every client whose config folder
/// or file the repository already has, plus the agent running `init` when one is detected, else
/// Claude Code (`.mcp.json`). Clients only installed on the machine get an optional
/// `xcloom mcp install --<client> --global` step instead of a new folder in the repository.
fn repo_mcp_clients(repo_real: &Path, current: Option<InitMcpClient>) -> Vec<InitMcpClient> {
    let mut clients = detect_repo_mcp_clients_with(repo_real, None, &[], &[], None, None);
    if let Some(current) = current.filter(|c| *c != InitMcpClient::Claude) {
        // The list always starts with Claude Code; keep it only when the repository has `.claude/`.
        if !repo_real.join(".claude").is_dir() {
            clients.retain(|c| *c != InitMcpClient::Claude);
        }
        if !clients.contains(&current) {
            clients.insert(0, current);
        }
    }
    clients
}

fn is_standard_build_configuration(name: &str) -> bool {
    matches!(name.trim(), "Debug" | "Release")
}

/// Detect custom (non-`"Debug"` / non-`"Release"`) build configurations from the selected
/// `.xcscheme` (or `project.pbxproj` `defaultConfigurationName` fallback) and format the
/// `.xcloom.json` `"configuration"` value (`String` when all actions share one custom config, or
/// a per-mode object when launch/test/archive differ).
pub(crate) fn detect_custom_configuration_for_init(
    container_path: &Path,
    scheme: &str,
) -> Option<Value> {
    let confine_root = container_path.parent();
    let cfgs = xcloom_direct::xcscheme::resolve_scheme_build_configurations(
        container_path,
        scheme,
        confine_root,
    );
    let launch_cfg = xcloom_direct::xcscheme::resolve_scheme_default_configuration(
        container_path,
        Some(scheme),
        false,
        false,
        confine_root,
    );
    let test_cfg = xcloom_direct::xcscheme::resolve_scheme_default_configuration(
        container_path,
        Some(scheme),
        true,
        false,
        confine_root,
    );
    let archive_cfg = xcloom_direct::xcscheme::resolve_scheme_default_configuration(
        container_path,
        Some(scheme),
        false,
        true,
        confine_root,
    );

    let custom_launch = launch_cfg
        .as_deref()
        .filter(|c| !c.trim().is_empty() && !is_standard_build_configuration(c));
    let custom_test = test_cfg
        .as_deref()
        .filter(|c| !c.trim().is_empty() && !is_standard_build_configuration(c));
    let custom_archive = archive_cfg
        .as_deref()
        .filter(|c| !c.trim().is_empty() && !is_standard_build_configuration(c));

    if custom_launch.is_none() && custom_test.is_none() && custom_archive.is_none() {
        return None;
    }

    // When all declared non-empty configs agree on the same custom configuration name (for example
    // `defaultConfigurationName = Staging` or Launch/Test/Archive all set to `Staging`), persist
    // `"configuration": "Staging"`.
    if let Some(primary) = custom_launch.or(custom_test).or(custom_archive) {
        let launch_agrees = cfgs.launch.as_deref().is_none_or(|c| c == primary);
        let test_agrees = cfgs.test.as_deref().is_none_or(|c| c == primary);
        let archive_agrees = cfgs.archive.as_deref().is_none_or(|c| c == primary);
        if launch_agrees && test_agrees && archive_agrees {
            return Some(json!(primary));
        }
    }

    let mut map = serde_json::Map::new();
    if let Some(l) = launch_cfg.as_deref().filter(|s| !s.trim().is_empty())
        && (!is_standard_build_configuration(l) || custom_test.is_some())
    {
        map.insert("build".into(), json!(l));
    }
    if let Some(t) = test_cfg.as_deref().filter(|s| !s.trim().is_empty())
        && !is_standard_build_configuration(t)
    {
        map.insert("test".into(), json!(t));
    }
    if let Some(a) = archive_cfg.as_deref().filter(|s| !s.trim().is_empty())
        && (!is_standard_build_configuration(a) || !map.is_empty())
    {
        map.insert("archive".into(), json!(a));
        map.insert("testflight".into(), json!(a));
    }
    if map.is_empty() {
        None
    } else {
        Some(Value::Object(map))
    }
}

fn mcp_request_for_client<'a>(
    repo_real: &'a Path,
    client: InitMcpClient,
    dry_run: bool,
) -> McpConfigRequest<'a> {
    McpConfigRequest {
        op: McpOp::Install,
        repo: repo_real,
        claude: client == InitMcpClient::Claude,
        cursor: client == InitMcpClient::Cursor,
        codex: client == InitMcpClient::Codex,
        opencode: client == InitMcpClient::OpenCode,
        zed: client == InitMcpClient::Zed,
        vscode: client == InitMcpClient::Vscode,
        antigravity: client == InitMcpClient::Antigravity,
        windsurf: client == InitMcpClient::Windsurf,
        all: false,
        global: false,
        repo_local_only: true,
        home_override: None,
        dry_run,
        json: false,
    }
}

fn is_real_git_repo(repo_real: &Path) -> bool {
    Command::new("git")
        .arg("-C")
        .arg(repo_real)
        .args(["rev-parse", "--git-dir"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// A file's bytes before an `init` step touches it, so the report lists the file under
/// `written` only when the step changed it (an idempotent rerun lists nothing).
struct FileSnapshot {
    path: PathBuf,
    /// `None` when the file did not exist.
    bytes: Option<Vec<u8>>,
}

impl FileSnapshot {
    fn take(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
            bytes: fs::read(path).ok(),
        }
    }

    fn record_if_changed(&self, written: &mut Vec<PathBuf>) {
        if fs::read(&self.path).ok() != self.bytes && !written.contains(&self.path) {
            written.push(self.path.clone());
        }
    }
}

pub(crate) struct PlannedSkillTargets {
    pub(crate) claude: bool,
    pub(crate) codex: bool,
    pub(crate) agy: bool,
    pub(crate) cursor: bool,
    pub(crate) opencode: bool,
    pub(crate) agents: bool,
}

pub(crate) fn planned_skill_targets_with(
    repo_real: &Path,
    claude_hook: bool,
    mcp_clients: &[InitMcpClient],
    explicit_mcp_clients: bool,
    home_dir: Option<&Path>,
    path_env: Option<&std::ffi::OsStr>,
) -> PlannedSkillTargets {
    let claude_installed = home_dir
        .is_some_and(|h| h.join(".claude").is_dir() || h.join(".claude.json").is_file())
        || find_executable_on_path("claude", path_env);
    let claude = claude_hook
        || repo_real.join(".claude").is_dir()
        || claude_installed
        || (explicit_mcp_clients && mcp_clients.contains(&InitMcpClient::Claude));
    let codex = repo_real.join(".codex").is_dir() || mcp_clients.contains(&InitMcpClient::Codex);
    let agy = repo_real.join(".antigravity").is_dir()
        || repo_real.join(".gemini").is_dir()
        || mcp_clients.contains(&InitMcpClient::Antigravity);
    let cursor = repo_real.join(".cursor").is_dir() || mcp_clients.contains(&InitMcpClient::Cursor);
    let opencode = repo_real.join(".opencode").is_dir()
        || repo_real.join("opencode.json").is_file()
        || mcp_clients.contains(&InitMcpClient::OpenCode);
    let agents =
        repo_real.join(".agents").is_dir() || codex || agy || (!claude && !cursor && !opencode);
    PlannedSkillTargets {
        claude,
        codex,
        agy,
        cursor,
        opencode,
        agents,
    }
}

/// Runs a project generator (XcodeGen / Tuist), announcing it first and reporting any failure.
pub(crate) fn run_project_generator(repo: &Path, program: &str, args: &[&str]) -> Result<()> {
    let display = std::iter::once(program)
        .chain(args.iter().copied())
        .collect::<Vec<_>>()
        .join(" ");
    eprintln!(
        "Running `{display}` in {} to generate the Xcode project (--no-generate skips it)",
        crate::term_style::tilde_path(
            &repo.display().to_string(),
            Some(&xcloom_core::config::home_dir())
        )
    );
    match Command::new(program).args(args).current_dir(repo).output() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(CliError::err(
            "generator_failed",
            format!("`{program}` is not installed or not on PATH; install it, or rerun with --no-generate --scheme <name>"),
        )),
        Err(e) => Err(CliError::err(
            "generator_failed",
            format!("could not run `{display}`: {e} (rerun with --no-generate to skip it)"),
        )),
        Ok(out) if !out.status.success() => {
            let mut text = String::from_utf8_lossy(&out.stderr).into_owned();
            if text.trim().is_empty() {
                text = String::from_utf8_lossy(&out.stdout).into_owned();
            }
            let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
            Err(CliError::err(
                "generator_failed",
                format!(
                    "`{display}` failed ({}):\n{}\nFix the project spec, or rerun with --no-generate to skip generation",
                    out.status,
                    lines[lines.len().saturating_sub(12)..].join("\n")
                ),
            ))
        }
        Ok(_) => Ok(()),
    }
}

/// Test helper for checks on the files `init` writes. It skips step 5, the doctor summary,
/// which probes the host (Keychain identities, Accessibility, the simulator bridge): that takes
/// about a second per call and depends on the machine. Callers cannot see its output. The full
/// path including doctor runs in `dx_init_doctor_tests`.
#[cfg(test)]
pub(crate) fn run_init(repo: &Path, opts: &InitOptions) -> Result<()> {
    run_init_with_claude_hook(repo, opts, false)
}

#[cfg(test)]
pub(crate) fn run_init_with_claude_hook(
    repo: &Path,
    opts: &InitOptions,
    claude_hook: bool,
) -> Result<()> {
    run_init_with_extras(
        repo,
        opts,
        &InitHookArgs {
            claude_hook,
            skip_doctor: true,
            ..Default::default()
        },
    )
}

pub(crate) fn run_init_with_extras(
    repo: &Path,
    opts: &InitOptions,
    extras: &InitHookArgs,
) -> Result<()> {
    run_init_in(repo, opts, extras, &InitEnv::from_process())
}

/// Runs every `init` step against the machine described by `env` and returns the report;
/// prints nothing except a project generator's progress line.
pub(crate) fn build_init_report(
    repo: &Path,
    opts: &InitOptions,
    extras: &InitHookArgs,
    env: &InitEnv,
) -> Result<InitOutcome> {
    if !repo.exists() {
        return Err(CliError::err(
            "repo_not_found",
            format!(
                "repository directory '{}' does not exist; pass an existing Apple project directory with `xcloom init --repo <dir>`",
                repo.display()
            ),
        ));
    }
    if !repo.is_dir() {
        return Err(CliError::err(
            "invalid_repo",
            format!(
                "'{}' is not a directory; pass an Apple project directory with `xcloom init --repo <dir>`",
                repo.display()
            ),
        ));
    }
    let explicit_mcp_clients = match extras.mcp_clients.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(parse_mcp_clients_arg(raw)?),
        _ => None,
    };
    let repo_real =
        fs::canonicalize(repo).with_context(|| format!("resolving {}", repo.display()))?;
    let out_cfg = repo_real.join(".xcloom.json");
    // A committed `.xcloom.json` (a cloned team repository) stays as it is; everything else is
    // still set up. `--force` regenerates it.
    let preserve_existing_config = out_cfg.exists() && !opts.force;
    let wf_path = repo_real
        .join(".github")
        .join("workflows")
        .join("xcloom.yml");
    if opts.github_actions && wf_path.exists() && !opts.force && !extras.dry_run {
        return Err(CliError::err(
            "workflow_exists",
            format!(
                "{} already exists (pass --force to overwrite)",
                wf_path.display()
            ),
        ));
    }

    let dir_name = repo_real
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("App")
        .to_string();
    let mut warnings: Vec<String> = Vec::new();
    let mut written: Vec<PathBuf> = Vec::new();
    let mut planned: Vec<PathBuf> = Vec::new();
    // `planned` (dry run), `ran` or `skipped` (--no-generate) when the repository has a
    // generator spec and `.xcloom.json` is written.
    let mut generator_status: Option<&str> = None;
    let project_kind: Option<project_detect::ProjectKind>;

    let (
        project_generator,
        workspace,
        project,
        scheme,
        scheme_source,
        scheme_guessed,
        name,
        workspace_root,
        custom_configuration,
        generator_ran,
    ) = if preserve_existing_config {
        let raw_existing = fs::read_to_string(&out_cfg)
            .with_context(|| format!("reading existing {}", out_cfg.display()))?;
        // The same typed error `build` reports, so both name `xcloom init --force` as the fix.
        let existing = Value::Object(xcloom_core::config::parse_repo_config::<
            serde_json::Map<String, Value>,
        >(&out_cfg, &raw_existing)?);
        project_kind = project_detect::detect_project(&repo_real).kind();
        let explicit_scheme = opts
            .scheme
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from);
        let (scheme, scheme_source) = if let Some(s) = explicit_scheme {
            (s, "flag")
        } else if let Some(s) = existing
            .get("scheme")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            (s.to_string(), "existing_config")
        } else {
            return Err(CliError::err(
                "scheme_not_detected",
                format!(
                    "existing {} is missing `scheme`; pass --scheme <name> or --force to regenerate",
                    out_cfg.display()
                ),
            ));
        };
        let pg = existing
            .get("project_generator")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let ws = existing
            .get("workspace")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let proj = existing
            .get("project")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let app_name = existing
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(&dir_name)
            .to_string();
        let ws_root = existing
            .get("workspace_root")
            .and_then(Value::as_str)
            .map(String::from);
        let custom_cfg = existing
            .get("configuration")
            .filter(|v| !v.is_null())
            .cloned();
        (
            pg,
            ws,
            proj,
            scheme,
            scheme_source,
            false,
            app_name,
            ws_root,
            custom_cfg,
            false,
        )
    } else {
        let mut detected = project_detect::detect_project(&repo_real);
        let generator = detected.generator;
        let project_generator = generator.map_or("", |g| g.command);

        let mut generator_ran = false;
        if let Some(g) = generator {
            if extras.dry_run {
                generator_status = Some("planned");
            } else if opts.no_generate {
                generator_status = Some("skipped");
                warnings.push(format!(
                    "skipped `{project_generator}` (--no-generate); scheme detection only sees projects that already exist"
                ));
            } else {
                run_project_generator(&repo_real, g.program, g.args)?;
                generator_ran = true;
                generator_status = Some("ran");
                detected = project_detect::detect_project(&repo_real);
            }
        }
        project_kind = detected.kind();

        let search = detected.search;
        let container = search.container;
        for hint in &search.partial_hints {
            warnings.push(hint.message.clone());
        }
        let has_package = detected.has_package;
        if container.is_none() && !has_package && project_generator.is_empty() {
            let partial_suffix = format_partial_hints_suffix(&search.partial_hints);
            return Err(CliError::err(
                "project_not_found",
                format!(
                    "no Xcode project found; {}{partial_suffix}. Run `xcloom init` in your app's directory or pass --repo <dir>",
                    project_detect::searched_description(&repo_real)
                ),
            ));
        }
        let mut workspace = String::new();
        let mut project = String::new();
        if let Some(c) = &container {
            match c.kind {
                project_detect::ContainerKind::Workspace => workspace = c.rel.clone(),
                project_detect::ContainerKind::Project => project = c.rel.clone(),
            }
        }

        let explicit_scheme = opts
            .scheme
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from);
        let (scheme, scheme_source, scheme_guessed) = if let Some(s) = explicit_scheme {
            (s, "flag", false)
        } else if let Some(c) = &container {
            let shared = project_detect::discover_shared_scheme_candidates(c);
            let (candidates, source) = if !shared.is_empty() {
                (shared, "shared_scheme_file")
            } else {
                let pbx_targets = project_detect::pbxproj_app_target_names(c);
                if !pbx_targets.is_empty() {
                    (
                        pbx_targets
                            .into_iter()
                            .map(project_detect::SchemeCandidate::from_pbxproj_app_target)
                            .collect(),
                        "pbxproj_app_target",
                    )
                } else {
                    match project_detect::xcodebuild_list_schemes(&repo_real, c) {
                        Ok(list) => (
                            list.into_iter()
                                .map(project_detect::SchemeCandidate::from_name)
                                .collect(),
                            "xcodebuild_list",
                        ),
                        Err(e) => {
                            return Err(CliError::err(
                                "scheme_not_detected",
                                format!(
                                    "could not detect a scheme for {} ({} has no shared schemes or application targets in project.pbxproj, and {e}). Pass --scheme <name>",
                                    c.rel, c.rel
                                ),
                            ))
                        }
                    }
                }
            };
            let parent_hint = c
                .path
                .parent()
                .filter(|p| *p != repo_real.as_path())
                .and_then(|p| p.file_name())
                .and_then(|s| s.to_str());
            let mut repo_hints = vec![dir_name.as_str()];
            if let Some(ph) = parent_hint {
                repo_hints.push(ph);
            }
            match project_detect::choose_scheme_for_context(
                &candidates,
                c.stem(),
                &repo_hints,
                project_detect::TargetPlatform::Ios,
            ) {
                Ok(choice) => {
                    warnings.extend(choice.warnings);
                    (choice.scheme, source, choice.guessed)
                }
                Err(e) => {
                    let facts = crate::error_guidance::ErrorFacts {
                        available_schemes: candidates.iter().map(|c| c.name.clone()).collect(),
                        ..Default::default()
                    };
                    return Err(CliError::with_facts(
                        "scheme_not_detected",
                        format!(
                            "could not pick a scheme for {}: {e}. Pass --scheme <name>",
                            c.rel
                        ),
                        facts,
                    ));
                }
            }
        } else if let Some(g) = generator.filter(|_| extras.dry_run) {
            // The real run generates the project first and then reads its schemes. Without it,
            // XcodeGen's application targets are the schemes; otherwise the scheme stays open.
            let targets = if g.kind == project_detect::ProjectKind::XcodeGen {
                project_detect::xcodegen_app_targets(&repo_real)
            } else {
                Vec::new()
            };
            let candidates: Vec<project_detect::SchemeCandidate> = targets
                .into_iter()
                .map(project_detect::SchemeCandidate::from_pbxproj_app_target)
                .collect();
            match project_detect::choose_scheme_for_context(
                &candidates,
                &dir_name,
                &[dir_name.as_str()],
                project_detect::TargetPlatform::Ios,
            ) {
                Ok(choice) => {
                    warnings.extend(choice.warnings);
                    (choice.scheme, "xcodegen_app_target", choice.guessed)
                }
                Err(_) => (String::new(), "after_generator", false),
            }
        } else if has_package {
            match xcloom_direct::discover_spm_executable_product(&repo_real, None) {
                Ok(product) => (product, "swiftpm_executable_product", false),
                Err(e) => {
                    return Err(CliError::err(
                        "scheme_not_detected",
                        format!("Package.swift has no executable product to build ({e:#}). Pass --scheme <name>"),
                    ))
                }
            }
        } else {
            let partial_suffix = format_partial_hints_suffix(&search.partial_hints);
            return Err(CliError::err(
                "missing_generated_project",
                format!(
                    "{} found but no complete .xcodeproj/.xcworkspace exists{}{partial_suffix}; run `{project_generator}` (and `pod install` if using CocoaPods), or pass --scheme <name> to write the config anyway",
                    if project_generator.starts_with("xcodegen") { "project.yml" } else { "Project.swift" },
                    if generator_ran { " after running the generator" } else { " yet" }
                ),
            ));
        };
        let team_id = detect_team_id_for_container(&repo_real, container.as_ref());
        // The app's name: the Xcode project or workspace (`Demo.xcodeproj` -> `Demo`), else the
        // SwiftPM product; the directory name (often `ios`) only when neither exists.
        let name = container
            .as_ref()
            .map(|c| c.stem().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| (!scheme.is_empty()).then(|| scheme.clone()))
            .unwrap_or_else(|| dir_name.clone());
        let workspace_root = container
            .as_ref()
            .and_then(|c| local_packages_workspace_root(&repo_real, &c.path, &mut warnings));
        let custom_configuration = container
            .as_ref()
            .and_then(|c| detect_custom_configuration_for_init(&c.path, &scheme));
        let mut doc = serde_json::Map::new();
        // No `slot`: a slot in .xcloom.json sends builds to the cluster, and `init` must leave the
        // repository building on this machine until the user opts in.
        doc.insert("name".into(), json!(name));
        if let Some(root) = &workspace_root {
            doc.insert("workspace_root".into(), json!(root));
        }
        if !project_generator.is_empty() {
            doc.insert("project_generator".into(), json!(project_generator));
        }
        if !workspace.is_empty() {
            doc.insert("workspace".into(), json!(workspace));
        } else if !project.is_empty() {
            doc.insert("project".into(), json!(project));
        }
        if !scheme.is_empty() {
            doc.insert("scheme".into(), json!(scheme));
        }
        if let Some(ref cfg_val) = custom_configuration {
            doc.insert("configuration".into(), cfg_val.clone());
        }
        if !team_id.is_empty() {
            doc.insert("team_id".into(), json!(team_id));
        }
        // `compilation_mode` / `optimization_level` are deliberately not written: the project's own
        // build settings apply unless the user opts in to an override in `.xcloom.json`.
        // `CURRENT_PROJECT_VERSION` is an Xcode build setting; a SwiftPM package has none.
        if project_kind != Some(project_detect::ProjectKind::SwiftPackage) {
            doc.insert(
                "version_placeholders".into(),
                json!({ "CURRENT_PROJECT_VERSION": "1" }),
            );
        }
        // `export` is omitted so `export.internal_only` and `export.upload_symbols` both use their
        // defaults (`true` for `archive` / `testflight`); `build-and-cluster.md` documents overrides.

        if extras.dry_run {
            planned.push(out_cfg.clone());
        } else {
            fs::write(
                &out_cfg,
                serde_json::to_string_pretty(&Value::Object(doc))? + "\n",
            )?;
            written.push(out_cfg.clone());
        }
        (
            project_generator.to_string(),
            workspace,
            project,
            scheme,
            scheme_source,
            scheme_guessed,
            name,
            workspace_root,
            custom_configuration,
            generator_ran,
        )
    };

    let github_actions_status = if opts.github_actions {
        if extras.dry_run {
            planned.push(wf_path.clone());
            json!({ "status": "planned", "path": wf_path })
        } else {
            if let Some(wf_dir) = wf_path.parent() {
                fs::create_dir_all(wf_dir)?;
            }
            let branch = detect_default_git_branch(&repo_real);
            let wf_body = render_github_actions_workflow(XCLOOM_WORKFLOW_VERSION, &scheme, &branch);
            let before = FileSnapshot::take(&wf_path);
            if before.bytes.as_deref() != Some(wf_body.as_bytes()) {
                fs::write(&wf_path, wf_body)?;
            }
            before.record_if_changed(&mut written);
            json!({ "status": "installed", "path": wf_path })
        }
    } else {
        json!({ "status": "skipped", "reason": "pass --github-actions to generate workflow" })
    };

    let lsp_status = if !opts.lsp {
        json!({ "status": "skipped", "reason": "pass --lsp to generate SourceKit-LSP configs" })
    } else if extras.dry_run {
        let paths = vec![
            repo_real.join("buildServer.json"),
            repo_real.join(".sourcekit-lsp/config.json"),
        ];
        planned.extend(paths.iter().cloned());
        json!({ "status": "planned", "paths": paths })
    } else {
        let before: Vec<FileSnapshot> = [
            repo_real.join("buildServer.json"),
            repo_real.join(".sourcekit-lsp/config.json"),
        ]
        .iter()
        .map(|p| FileSnapshot::take(p))
        .collect();
        let lsp = devux::generate_lsp_configs(&repo_real, true)?;
        let paths: Vec<PathBuf> = ["build_server_path", "sourcekit_config_path"]
            .into_iter()
            .filter_map(|key| lsp.get(key).and_then(Value::as_str).map(PathBuf::from))
            .collect();
        for path in &paths {
            match before.iter().find(|s| &s.path == path) {
                Some(snapshot) => snapshot.record_if_changed(&mut written),
                None => written.push(path.clone()),
            }
        }
        json!({ "status": "installed", "paths": paths })
    };

    let git_repo = is_real_git_repo(&repo_real);
    let claude_present = env.claude_present(&repo_real);

    // Step 2: Git merge drivers for .pbxproj / .xcstrings. The attribute rules go to the clone's
    // own `info/attributes` and the driver commands to `.git/config`: git tracks neither, and
    // every clone has to set up the drivers itself anyway. `xcloom merge install-git-driver`
    // writes a committable `.gitattributes` for teams that want one. A SwiftPM package has no
    // `.pbxproj`, so it gets none unless asked with the hidden `--merge-drivers`.
    let merge_drivers_status = if extras.skip_merge_drivers {
        json!({ "status": "skipped", "reason": "--skip-merge-drivers" })
    } else if project_kind == Some(project_detect::ProjectKind::SwiftPackage) && !opts.merge_drivers
    {
        json!({ "status": "skipped", "reason": "SwiftPM package, no .pbxproj" })
    } else if !git_repo && !opts.merge_drivers {
        json!({ "status": "skipped", "reason": "not a git repository" })
    } else if extras.dry_run {
        let attrs = merge_cli::git_path(&repo_real, "info/attributes").ok();
        if let Some(a) = &attrs {
            planned.push(a.clone());
        }
        json!({ "status": "planned", "attributes_path": attrs })
    } else {
        match merge_cli::install_git_merge_drivers_to(&repo_real, merge_cli::MergeAttributes::Local)
        {
            Ok(drv) => {
                // A rerun that finds both rules in place leaves the file alone.
                if let (Some(p), true) = (
                    drv["gitattributes_path"].as_str(),
                    drv["attributes_written"] == true,
                ) {
                    written.push(PathBuf::from(p));
                }
                json!({
                    "status": "installed",
                    "attributes_path": drv["gitattributes_path"],
                    "added_attributes": drv["added_attributes"],
                })
            }
            Err(e) if opts.merge_drivers => {
                let missing_git = e.chain().any(|cause| {
                    cause
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|ioe| ioe.kind() == std::io::ErrorKind::NotFound)
                });
                return Err(if missing_git {
                    CliError::err(
                        "git_not_found",
                        "`git` is required for `--merge-drivers` but was not found on PATH; install git or Xcode Command Line Tools (`xcode-select --install`), or rerun `xcloom init --skip-merge-drivers`",
                    )
                } else {
                    e
                });
            }
            Err(e) => {
                warnings.push(format!("skipped Git merge drivers: {e:#}"));
                json!({ "status": "skipped", "reason": format!("{e:#}") })
            }
        }
    };

    // Step 3: the Claude Code hot-reload hook, in the personal `.claude/settings.local.json`.
    let hook_path = repo_real
        .join(CLAUDE_LOCAL_SETTINGS[0])
        .join(CLAUDE_LOCAL_SETTINGS[1]);
    let mut hook_in_local_settings = false;
    let claude_hook_status = if extras.skip_claude_hook {
        json!({ "status": "skipped", "reason": "--skip-claude-hook" })
    } else if !claude_present && !extras.claude_hook {
        json!({ "status": "skipped", "reason": "Claude Code not in use here: no CLAUDECODE, no .claude folder in the repository or home" })
    } else if shared_claude_settings_have_xcloom_hook(&repo_real) {
        json!({ "status": "skipped", "reason": ".claude/settings.json already runs an XCLoom hook" })
    } else if extras.dry_run {
        planned.push(hook_path.clone());
        hook_in_local_settings = true;
        json!({ "status": "planned", "path": hook_path })
    } else {
        let command = claude_hook_command(env.xcloom_exe.as_deref());
        match install_claude_hooks(&repo_real, &command) {
            Ok(saved) => {
                if let (true, Some(backup)) = (saved.dropped_comments, &saved.backup) {
                    warnings.push(format!(
                        "{} had comments, which the rewritten file does not keep; the original is at {}",
                        saved.path.display(),
                        backup.display()
                    ));
                }
                if saved.changed {
                    written.push(saved.path.clone());
                }
                hook_in_local_settings = true;
                json!({
                    "status": if saved.changed { "installed" } else { "unchanged" },
                    "path": saved.path,
                    "command": command,
                    "backup": saved.backup,
                })
            }
            Err(e) if extras.claude_hook => return Err(e),
            Err(e) => {
                warnings.push(format!("skipped the Claude Code hook: {e:#}"));
                json!({ "status": "skipped", "reason": format!("{e:#}") })
            }
        }
    };

    // Step 4: keep XCLoom's local files out of commits: `.xcloom/` (build, matrix, and dev
    // state), the generator stamp, and the personal Claude Code settings that hold the hook.
    let mut ignore_entries = vec![".xcloom/"];
    if !project_generator.is_empty() {
        ignore_entries.push(xcloom_worker::gen_cache::GEN_STAMP_FILENAME);
    }
    if hook_in_local_settings {
        // The trailing `*` also covers backups an earlier XCLoom wrote next to the file.
        ignore_entries.push(".claude/settings.local.json*");
    }
    let gitignore_status = if !repo_real.ancestors().any(|d| d.join(".git").exists()) {
        json!({ "status": "skipped", "reason": "not inside a git work tree" })
    } else {
        let (path, missing) =
            ensure_gitignore_entries(&repo_real, &ignore_entries, !extras.dry_run)?;
        if !missing.is_empty() {
            if extras.dry_run {
                planned.push(path.clone());
            } else {
                written.push(path.clone());
            }
        }
        json!({
            "status": match (missing.is_empty(), extras.dry_run) {
                (true, _) => "unchanged",
                (false, true) => "planned",
                (false, false) => "updated",
            },
            "path": path,
            "added": missing,
        })
    };

    let resolved_mcp_clients = explicit_mcp_clients
        .clone()
        .unwrap_or_else(|| repo_mcp_clients(&repo_real, env.current_agent));
    let agents = detect_agents(&repo_real, env);
    // Inside a coding agent, `init` sets up that agent only; the others installed on this machine
    // get optional steps.
    let home_skill_agents: Vec<InitMcpClient> = match (env.current_agent, &explicit_mcp_clients) {
        (Some(current), None) => vec![current],
        _ => agents.clone(),
    };

    // Step 5: agent skills, in the skills folder in your home directory of the agent running
    // `init` (else of each detected agent), or in the repository with `--repo-skills`.
    let skills_status = if extras.skip_skill {
        json!({ "status": "skipped", "reason": "--skip-skill" })
    } else {
        let scope = if extras.repo_skills { "repo" } else { "user" };
        let skill_opts = if extras.repo_skills {
            let sk = planned_skill_targets_with(
                &repo_real,
                claude_present || extras.claude_hook,
                &resolved_mcp_clients,
                explicit_mcp_clients.is_some(),
                env.home.as_deref(),
                env.path_env.as_deref(),
            );
            Some(SkillInstallOptions {
                repo: &repo_real,
                claude: sk.claude,
                codex: sk.codex,
                cursor: sk.cursor,
                agy: sk.agy,
                opencode: sk.opencode,
                agents: sk.agents,
                global: false,
                explicit_dir: None,
                only: SkillInstallSelection::All,
            })
        } else {
            env.home.as_ref().map(|_| {
                let has = |c: InitMcpClient| home_skill_agents.contains(&c);
                SkillInstallOptions {
                    repo: &repo_real,
                    claude: has(InitMcpClient::Claude),
                    codex: has(InitMcpClient::Codex),
                    cursor: has(InitMcpClient::Cursor),
                    agy: has(InitMcpClient::Antigravity),
                    opencode: has(InitMcpClient::OpenCode),
                    agents: false,
                    global: true,
                    explicit_dir: None,
                    only: SkillInstallSelection::All,
                }
            })
        };
        match skill_opts {
            None => json!({
                "status": "skipped",
                "reason": "no home directory; pass --repo-skills to copy the skills into the repository",
            }),
            Some(o) => {
                let home = env.home.clone().unwrap_or_default();
                let mut dirs: Vec<PathBuf> = Vec::new();
                for (_, d) in skill_parent_dirs(&o, &home) {
                    if !dirs.contains(&d) {
                        dirs.push(d);
                    }
                }
                if extras.dry_run {
                    json!({ "status": "planned", "scope": scope, "dirs": dirs })
                } else {
                    let sk_res = execute_skill_install_with_home(&o, &home)?;
                    json!({
                        "status": "installed",
                        "scope": scope,
                        "dirs": dirs,
                        "installed_count": sk_res["installed"].as_array().map(Vec::len).unwrap_or(0),
                    })
                }
            }
        }
    };

    // Step 6: register the XCLoom MCP server for Claude Code (.mcp.json) plus clients the
    // repository already has a config folder for (or the explicit `--mcp-clients` list).
    // Antigravity reads MCP servers only from global `~/.gemini/config/mcp_config.json`, so
    // `init` never writes an unused `<repo>/.antigravity/mcp.json` and points at
    // `xcloom mcp install --antigravity`. Clients only installed on the machine get a
    // `xcloom mcp install --<client> --global` next step.
    let mut mcp_failures: Vec<String> = Vec::new();
    let mcp_elsewhere: Vec<InitMcpClient> = if extras.skip_mcp || explicit_mcp_clients.is_some() {
        Vec::new()
    } else {
        agents
            .iter()
            .copied()
            .filter(|c| !resolved_mcp_clients.contains(c))
            .collect()
    };
    let mcp_status = if extras.skip_mcp {
        json!({ "status": "skipped", "reason": "--skip-mcp", "clients": [] })
    } else {
        let mut client_reports: Vec<Value> = Vec::new();
        let mut any_error = false;
        // One client's broken config never stops the others; a client the user named
        // explicitly still fails `init` once everything else is done.
        for client in resolved_mcp_clients.iter().copied() {
            if client == InitMcpClient::Antigravity {
                client_reports.push(json!({
                    "client": "antigravity",
                    "status": "requires_global",
                    "path": "~/.gemini/config/mcp_config.json",
                    "changed": false,
                    "note": "Antigravity reads MCP servers globally from ~/.gemini/config/mcp_config.json (not a repo-local file); run `xcloom mcp install --antigravity` to register it.",
                }));
                continue;
            }
            let req = mcp_request_for_client(&repo_real, client, extras.dry_run);
            let applied = mcp_install::apply(&req)
                .and_then(|rep| mcp_install::report_error(&rep).map_or(Ok(rep), Err));
            match applied {
                Ok(rep) => {
                    for w in rep["warnings"].as_array().into_iter().flatten() {
                        if let Some(w) = w.as_str().filter(|w| !warnings.iter().any(|x| x == w)) {
                            warnings.push(w.to_string());
                        }
                    }
                    if let Some(arr) = rep["installed"].as_array() {
                        for item in arr {
                            if let Some(p_str) = item["path"].as_str() {
                                let p = PathBuf::from(p_str);
                                if extras.dry_run {
                                    if !planned.contains(&p) {
                                        planned.push(p);
                                    }
                                } else if item["changed"].as_bool() == Some(true)
                                    && !written.contains(&p)
                                {
                                    written.push(p);
                                }
                            }
                            client_reports.push(item.clone());
                        }
                    }
                }
                Err(err) => {
                    if explicit_mcp_clients.is_some() {
                        mcp_failures.push(format!("{}: {err:#}", client.as_str()));
                    }
                    any_error = true;
                    warnings.push(format!(
                        "could not update MCP config for {}: {err:#}",
                        client.as_str()
                    ));
                    client_reports.push(json!({
                        "client": client.as_str(),
                        "status": "skipped",
                        "error": format!("{err:#}"),
                    }));
                }
            }
        }
        let status = if extras.dry_run {
            "planned"
        } else if any_error {
            "partial"
        } else {
            "installed"
        };
        json!({
            "status": status,
            "clients": client_reports,
            "not_in_repo": mcp_elsewhere.iter().map(|c| c.as_str()).collect::<Vec<_>>(),
        })
    };

    // Step 7: Environment health check summary (never fails init on optional warnings).
    let doctor_summary = if extras.dry_run || extras.skip_doctor {
        Value::Null
    } else {
        collect_doctor_summary_for_init(&repo_real)
    };

    let mut next_steps: Vec<(String, &'static str)> = vec![
        ("xcloom build".to_string(), "build the detected scheme"),
        ("xcloom test".to_string(), "run the project's test suite"),
    ];
    // Steps that change another editor's global config are optional: an agent that follows
    // `next_steps` must not edit editors the user did not ask about.
    let mut optional_steps: Vec<(String, &'static str)> = Vec::new();
    if !extras.skip_mcp && resolved_mcp_clients.contains(&InitMcpClient::Antigravity) {
        let step = (
            "xcloom mcp install --antigravity".to_string(),
            "register MCP in ~/.gemini/config/mcp_config.json",
        );
        match env.current_agent {
            None | Some(InitMcpClient::Antigravity) => next_steps.push(step),
            Some(_) => optional_steps.push(step),
        }
    }
    for c in &mcp_elsewhere {
        // Antigravity only reads its global config, which `--antigravity` always writes.
        let global = if *c == InitMcpClient::Antigravity {
            ""
        } else {
            " --global"
        };
        optional_steps.push((
            format!("xcloom mcp install --{}{global}", c.as_str()),
            "also use XCLoom from this editor (writes its config in your home directory)",
        ));
    }
    if extras.skip_skill {
        next_steps.push((
            "xcloom skill install".to_string(),
            "install bundled agent skills",
        ));
    }
    if extras.skip_mcp {
        next_steps.push((
            "xcloom mcp install".to_string(),
            "register the XCLoom MCP server",
        ));
    }
    if doctor_summary.get("ok").and_then(Value::as_bool) == Some(false) {
        next_steps.push(("xcloom doctor".to_string(), "see what needs fixing"));
    }

    let failure = (!mcp_failures.is_empty()).then(|| {
        format!(
            "could not register the MCP server for the requested clients:\n{}",
            mcp_failures.join("\n")
        )
    });
    let changed_clients: Vec<&str> = mcp_status["clients"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|c| c["changed"] == true && c["status"] != "requires_global")
        .filter_map(|c| c["client"].as_str())
        .collect();
    let restart_required = !extras.dry_run && !changed_clients.is_empty();
    let user_actions = init_user_actions(restart_required, env.current_agent, &changed_clients);
    let config_status = match (preserve_existing_config, extras.dry_run) {
        (true, _) => "kept",
        (false, true) => "planned",
        (false, false) => "written",
    };
    let report = json!({
        "dry_run": extras.dry_run,
        "config_path": out_cfg,
        "config_preserved": preserve_existing_config,
        "config_status": config_status,
        "written": written,
        "planned": planned,
        "project_kind": project_kind.map(project_detect::ProjectKind::as_str),
        "workspace": if workspace.is_empty() { Value::Null } else { json!(workspace) },
        "project": if project.is_empty() { Value::Null } else { json!(project) },
        "scheme": if scheme.is_empty() { Value::Null } else { json!(scheme) },
        "scheme_source": scheme_source,
        "scheme_guessed": scheme_guessed,
        "configuration": custom_configuration,
        "project_generator": if project_generator.is_empty() { Value::Null } else { json!(project_generator) },
        "name": name,
        "workspace_root": workspace_root,
        "generator_ran": generator_ran,
        "generator_status": generator_status,
        "current_agent": env.current_agent.map(InitMcpClient::as_str),
        "merge_drivers": merge_drivers_status,
        "gitignore": gitignore_status,
        "skills": skills_status,
        "mcp": mcp_status,
        "claude_hook": claude_hook_status,
        "github_actions": github_actions_status,
        "lsp": lsp_status,
        "doctor": doctor_summary,
        "warnings": warnings,
        "restart_required": restart_required,
        "user_actions": user_actions,
        "next_steps": next_steps.iter().map(|(c, _)| c.as_str()).collect::<Vec<_>>(),
        "optional_steps": optional_steps.iter().map(|(c, _)| c.as_str()).collect::<Vec<_>>(),
    });
    Ok(InitOutcome {
        report,
        next_steps,
        optional_steps,
        failure,
        repo_real,
    })
}

/// What the person has to do after `init` (an agent cannot): restart the agent so it loads the
/// MCP config that changed, and the approval or trust prompt of each client that asks for one.
pub(crate) fn init_user_actions(
    restart_required: bool,
    current_agent: Option<InitMcpClient>,
    changed_clients: &[&str],
) -> Vec<String> {
    if !restart_required {
        return Vec::new();
    }
    let agent = match current_agent {
        Some(InitMcpClient::Claude) => "Claude Code",
        Some(InitMcpClient::Codex) => "Codex",
        Some(InitMcpClient::Cursor) => "Cursor",
        Some(InitMcpClient::OpenCode) => "opencode",
        Some(InitMcpClient::Antigravity) => "Antigravity",
        _ => "your agent",
    };
    let mut actions = vec![format!(
        "Restart {agent} in this folder so it loads the xcloom MCP server"
    )];
    if changed_clients.contains(&"claude") {
        actions.push("Approve the xcloom server from .mcp.json when Claude Code asks".into());
    }
    if changed_clients.contains(&"codex") {
        actions.push(
            "Trust this folder when Codex asks; it reads .codex/config.toml only in trusted projects"
                .into(),
        );
    }
    actions
}

/// What `init` did (or would do), for `--json` and for the human report.
pub(crate) struct InitOutcome {
    pub(crate) report: Value,
    /// Commands with a short reason; the report keeps only the commands.
    pub(crate) next_steps: Vec<(String, &'static str)>,
    /// Steps for other editors on this machine, which `init` leaves alone.
    pub(crate) optional_steps: Vec<(String, &'static str)>,
    /// An MCP client named with `--mcp-clients` could not be registered.
    pub(crate) failure: Option<String>,
    pub(crate) repo_real: PathBuf,
}

/// `xcloom init` against the machine described by `env`.
pub(crate) fn run_init_in(
    repo: &Path,
    opts: &InitOptions,
    extras: &InitHookArgs,
    env: &InitEnv,
) -> Result<()> {
    let out = build_init_report(repo, opts, extras, env)?;
    if opts.json {
        crate::output::emit_json_report(
            &out.report,
            out.failure.as_deref().map(|m| ("runtime_error", m)),
        )?;
    } else {
        let text = crate::init_render::render_init_human(
            &out.report,
            &crate::init_render::InitRenderContext {
                repo: &out.repo_real,
                home: env.home.as_deref(),
                color: crate::term_style::TermEnv::stdout().color(),
                next_steps: &out.next_steps,
                optional_steps: &out.optional_steps,
            },
        );
        print!("{}", text.head);
        for w in &text.warnings {
            eprintln!("warning: {w}");
        }
        print!("{}", text.body);
    }
    out.failure.map_or(Ok(()), |m| Err(anyhow::anyhow!(m)))
}

/// `workspace_root` for a project whose local Swift packages (`XCLocalSwiftPackageReference`
/// with a `../` path) lie outside `repo_real`: the confinement root the build resolves
/// (`resolve_trusted_project_confine_root`), relative to `repo_real`. `None` without such
/// packages. When the build could not widen the root, a warning says to pass it.
fn local_packages_workspace_root(
    repo_real: &Path,
    container: &Path,
    warnings: &mut Vec<String>,
) -> Option<String> {
    let pbxproj = if container.extension().is_some_and(|e| e == "xcodeproj") {
        container.join("project.pbxproj")
    } else {
        // A workspace: the project next to it with the same stem, else none to inspect.
        container
            .with_extension("xcodeproj")
            .join("project.pbxproj")
    };
    let raw = fs::read_to_string(&pbxproj).ok()?;
    let outside = raw.contains("XCLocalSwiftPackageReference")
        && raw.lines().any(|l| {
            let l = l.trim();
            l.starts_with("relativePath") && l.contains("../")
        });
    if !outside {
        return None;
    }
    let root =
        xcloom_direct::resolve_trusted_project_confine_root(repo_real, container, None, false);
    let hops = repo_real.strip_prefix(&root).ok()?.components().count();
    if hops == 0 {
        warnings.push("the project references local Swift packages outside this directory and xcloom could not find a common root for them; set \"workspace_root\" in .xcloom.json (or pass --workspace-root) to the folder that holds the app and the packages".into());
        return None;
    }
    Some(vec![".."; hops].join("/"))
}

/// Makes `<repo>/.gitignore` list every entry in `entries` (`.xcloom/` and `/.xcloom` count as
/// the same entry), appending the missing ones under a `# XCLoom local state` comment when
/// `write` is set. Returns the file and the entries that were (or would be) added.
fn ensure_gitignore_entries<'a>(
    repo_real: &Path,
    entries: &[&'a str],
    write: bool,
) -> Result<(PathBuf, Vec<&'a str>)> {
    let path = repo_real.join(".gitignore");
    let current = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let norm = |l: &str| {
        l.trim()
            .trim_start_matches('/')
            .trim_end_matches('/')
            .to_string()
    };
    let present: Vec<String> = current.lines().map(norm).collect();
    let missing: Vec<&str> = entries
        .iter()
        .copied()
        .filter(|e| !present.contains(&norm(e)))
        .collect();
    if write && !missing.is_empty() {
        let mut out = current.clone();
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str("# XCLoom local state\n");
        for e in &missing {
            out.push_str(e);
            out.push('\n');
        }
        fs::write(&path, out).with_context(|| format!("writing {}", path.display()))?;
    }
    Ok((path, missing))
}

#[cfg(test)]
#[path = "init_cli_agent_tests.rs"]
mod agent_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_names_the_app_sets_workspace_root_and_ignores_the_generator_stamp() {
        let td = tempfile::tempdir().unwrap();
        let root = td.path().join("factory");
        let ios = root.join("apps/demo/ios");
        let proj = ios.join("Demo.xcodeproj");
        fs::create_dir_all(&proj).unwrap();
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::create_dir_all(root.join("packages/Core")).unwrap();
        fs::write(
            root.join("packages/Core/Package.swift"),
            "// swift-tools-version:5.9\n",
        )
        .unwrap();
        fs::write(ios.join("project.yml"), "name: Demo\n").unwrap();
        fs::write(
            proj.join("project.pbxproj"),
            "AA = { isa = PBXNativeTarget; name = Demo; productType = \"com.apple.product-type.application\"; };\n\
             BB = {\n\tisa = XCLocalSwiftPackageReference;\n\trelativePath = ../../../packages/Core;\n};\n",
        )
        .unwrap();
        fs::write(ios.join(".gitignore"), "build/").unwrap();
        run_init(
            &ios,
            &InitOptions {
                github_actions: false,
                force: false,
                lsp: false,
                merge_drivers: false,
                scheme: None,
                no_generate: true,
                json: false,
            },
        )
        .unwrap();
        let cfg: Value =
            serde_json::from_str(&fs::read_to_string(ios.join(".xcloom.json")).unwrap()).unwrap();
        assert_eq!(cfg["name"], "Demo", "{cfg}");
        assert_eq!(cfg["workspace_root"], "../../..", "{cfg}");
        assert!(cfg.get("export").is_none(), "init must omit export.upload_symbols=false so archive/testflight default to true: {cfg}");
        assert!(cfg["export"].get("internal_only").is_none(), "{cfg}");
        assert_eq!(
            fs::read_to_string(ios.join(".gitignore")).unwrap(),
            "build/\n\n# XCLoom local state\n.xcloom/\n.xcloom-gen-stamp\n"
        );
        // A second run does not add the line twice.
        run_init(
            &ios,
            &InitOptions {
                github_actions: false,
                force: true,
                lsp: false,
                merge_drivers: false,
                scheme: None,
                no_generate: true,
                json: false,
            },
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(ios.join(".gitignore"))
                .unwrap()
                .matches(".xcloom-gen-stamp")
                .count(),
            1
        );
    }

    #[test]
    fn init_falls_back_to_pbxproj_app_target_and_rejects_partial_element_workspace() {
        let td = tempfile::tempdir().unwrap();

        // 1. SampleComponentLibraryApp pattern: no xcschemes dir, valid project.pbxproj app target.
        let sample_repo = td.path().join("SampleComponentLibraryApp");
        let proj = sample_repo.join("SampleComponentLibraryApp.xcodeproj");
        fs::create_dir_all(&proj).unwrap();
        fs::write(
            proj.join("project.pbxproj"),
            "AA = { isa = PBXNativeTarget; name = SampleComponentLibraryApp; productType = \"com.apple.product-type.application\"; };\n",
        )
        .unwrap();
        run_init(
            &sample_repo,
            &InitOptions {
                github_actions: false,
                force: true,
                lsp: false,
                merge_drivers: false,
                scheme: None,
                no_generate: true,
                json: false,
            },
        )
        .unwrap();
        let cfg: Value =
            serde_json::from_str(&fs::read_to_string(sample_repo.join(".xcloom.json")).unwrap())
                .unwrap();
        assert_eq!(cfg["project"], "SampleComponentLibraryApp.xcodeproj");
        assert_eq!(cfg["scheme"], "SampleComponentLibraryApp");

        // 2. element-ios pattern: partial Riot.xcworkspace + partial Riot.xcodeproj + project.yml + Podfile.
        let el_repo = td.path().join("element-ios");
        fs::create_dir_all(el_repo.join("Riot.xcworkspace/xcshareddata/swiftpm")).unwrap();
        fs::create_dir_all(el_repo.join("Riot.xcodeproj/xcshareddata/xcschemes")).unwrap();
        fs::write(
            el_repo.join("Riot.xcodeproj/xcshareddata/xcschemes/Riot.xcscheme"),
            "<Scheme/>\n",
        )
        .unwrap();
        fs::write(el_repo.join("project.yml"), "name: Riot\n").unwrap();
        fs::write(el_repo.join("Podfile"), "platform :ios, '16.0'\n").unwrap();

        let err = run_init(
            &el_repo,
            &InitOptions {
                github_actions: false,
                force: true,
                lsp: false,
                merge_drivers: false,
                scheme: None,
                no_generate: true,
                json: false,
            },
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("contents.xcworkspacedata")
                && err.contains("xcodegen generate")
                && err.contains("pod install"),
            "expected actionable partial-container error, got: {err}"
        );
    }

    #[test]
    fn init_returns_typed_cli_errors_protects_existing_workflow_and_pins_release_without_token_argv(
    ) {
        let td = tempfile::tempdir().unwrap();
        let repo = td.path().join("DemoApp");
        fs::create_dir_all(repo.join("DemoApp.xcodeproj/xcshareddata/xcschemes")).unwrap();
        fs::write(
            repo.join("DemoApp.xcodeproj/project.pbxproj"),
            "// !$*UTF8*$!\n{}\n",
        )
        .unwrap();
        fs::write(
            repo.join("DemoApp.xcodeproj/xcshareddata/xcschemes/DemoApp.xcscheme"),
            "<Scheme/>\n",
        )
        .unwrap();

        // Pre-existing workflow must NOT be overwritten when `--force` is false, and `.xcloom.json`
        // must not be half-written either.
        let wf_path = repo.join(".github/workflows/xcloom.yml");
        fs::create_dir_all(wf_path.parent().unwrap()).unwrap();
        fs::write(&wf_path, "# custom workflow\n").unwrap();

        let wf_err = run_init(
            &repo,
            &InitOptions {
                github_actions: true,
                force: false,
                lsp: false,
                merge_drivers: false,
                scheme: None,
                no_generate: true,
                json: false,
            },
        )
        .unwrap_err();
        assert_eq!(crate::output::error_code(&wf_err), "workflow_exists");
        assert_eq!(fs::read_to_string(&wf_path).unwrap(), "# custom workflow\n");
        assert!(!repo.join(".xcloom.json").exists());

        // With `--force`, both `.xcloom.json` and `.github/workflows/xcloom.yml` are written,
        // using XCLoom's pinned OIDC GitHub Action without `curl | sh` or `--token`.
        run_init(
            &repo,
            &InitOptions {
                github_actions: true,
                force: true,
                lsp: false,
                merge_drivers: false,
                scheme: None,
                no_generate: true,
                json: false,
            },
        )
        .unwrap();
        let wf = fs::read_to_string(&wf_path).unwrap();
        assert!(
            wf.contains(&format!(
                "uses: xcloom/xcloom/deploy/github-actions/xcloom@{XCLOOM_WORKFLOW_VERSION}"
            )),
            "workflow must pin release version {XCLOOM_WORKFLOW_VERSION}:\n{wf}"
        );
        assert!(
            wf.contains("contents: read") && wf.contains("id-token: write"),
            "workflow must request OIDC id-token: write permission:\n{wf}"
        );
        assert!(
            wf.contains("url: https://cloud.xcloom.dev")
                && wf.contains("oidc: auto")
                && wf.contains("scheme: DemoApp"),
            "workflow must configure cloud.xcloom.dev OIDC and detected scheme:\n{wf}"
        );
        assert!(
            !wf.contains("curl ") && !wf.contains("install.sh"),
            "workflow must not use legacy curl | sh installer:\n{wf}"
        );
        assert!(
            !wf.contains("secrets.XCLOOM_TOKEN") && !wf.contains("--token"),
            "workflow must use OIDC rather than manual XCLOOM_TOKEN / --token:\n{wf}"
        );

        // Re-running without `--force` keeps the existing `.xcloom.json` byte for byte.
        let cfg_before = fs::read(repo.join(".xcloom.json")).unwrap();
        run_init(
            &repo,
            &InitOptions {
                github_actions: false,
                force: false,
                lsp: false,
                merge_drivers: false,
                scheme: None,
                no_generate: true,
                json: false,
            },
        )
        .unwrap();
        assert_eq!(fs::read(repo.join(".xcloom.json")).unwrap(), cfg_before);
    }

    #[test]
    fn init_detects_team_id_in_subproject_and_monorepo_and_reports_missing_generated_project() {
        let td = tempfile::tempdir().unwrap();

        // 1. Bug #8: React Native / Flutter `ios/*.xcodeproj` subproject team_id discovery.
        let rn_repo = td.path().join("RnApp");
        let rn_proj = rn_repo.join("ios/RnApp.xcodeproj");
        fs::create_dir_all(rn_proj.join("xcshareddata/xcschemes")).unwrap();
        fs::write(
            rn_proj.join("project.pbxproj"),
            "AA = { isa = PBXNativeTarget; name = RnApp; productType = \"com.apple.product-type.application\"; };\n\t\t\t\tDEVELOPMENT_TEAM = ABC123DEF4;\n",
        )
        .unwrap();
        fs::write(
            rn_proj.join("xcshareddata/xcschemes/RnApp.xcscheme"),
            "<Scheme/>\n",
        )
        .unwrap();
        run_init(
            &rn_repo,
            &InitOptions {
                github_actions: false,
                force: true,
                lsp: false,
                merge_drivers: false,
                scheme: None,
                no_generate: true,
                json: false,
            },
        )
        .unwrap();
        let rn_cfg: Value =
            serde_json::from_str(&fs::read_to_string(rn_repo.join(".xcloom.json")).unwrap())
                .unwrap();
        assert_eq!(rn_cfg["team_id"], json!("ABC123DEF4"));

        // 2. Bug #8: Depth-2 monorepo subproject (`firefox-ios/Client.xcodeproj`).
        let mono_repo = td.path().join("MonoRepo");
        let mono_proj = mono_repo.join("firefox-ios/Client.xcodeproj");
        fs::create_dir_all(mono_proj.join("xcshareddata/xcschemes")).unwrap();
        fs::write(
            mono_proj.join("project.pbxproj"),
            "BB = { isa = PBXNativeTarget; name = Client; productType = \"com.apple.product-type.application\"; };\n\t\t\t\tDEVELOPMENT_TEAM = \"9XYZ876543\";\n",
        )
        .unwrap();
        fs::write(
            mono_proj.join("xcshareddata/xcschemes/Client.xcscheme"),
            "<Scheme/>\n",
        )
        .unwrap();
        run_init(
            &mono_repo,
            &InitOptions {
                github_actions: false,
                force: true,
                lsp: false,
                merge_drivers: false,
                scheme: None,
                no_generate: true,
                json: false,
            },
        )
        .unwrap();
        let mono_cfg: Value =
            serde_json::from_str(&fs::read_to_string(mono_repo.join(".xcloom.json")).unwrap())
                .unwrap();
        assert_eq!(mono_cfg["team_id"], json!("9XYZ876543"));

        // 3. Bug #10: `xcloom init --no-generate` with `project.yml` and no generated project
        // emits `missing_generated_project` instead of `scheme_not_detected`.
        let gen_repo = td.path().join("XcodeGenOnly");
        fs::create_dir_all(&gen_repo).unwrap();
        fs::write(gen_repo.join("project.yml"), "name: GenOnly\n").unwrap();
        let err = run_init(
            &gen_repo,
            &InitOptions {
                github_actions: false,
                force: true,
                lsp: false,
                merge_drivers: false,
                scheme: None,
                no_generate: true,
                json: false,
            },
        )
        .unwrap_err();
        assert_eq!(crate::output::error_code(&err), "missing_generated_project");
    }

    #[test]
    fn init_reports_typed_errors_with_remediation_for_missing_or_file_repo_path() {
        let td = tempfile::tempdir().unwrap();
        let opts = InitOptions {
            github_actions: false,
            force: false,
            lsp: false,
            merge_drivers: false,
            scheme: None,
            no_generate: true,
            json: true,
        };

        let missing = td.path().join("does-not-exist");
        let missing_err = run_init(&missing, &opts).unwrap_err();
        assert_eq!(crate::output::error_code(&missing_err), "repo_not_found");
        assert!(
            missing_err.to_string().contains("--repo"),
            "missing repo error must suggest --repo remediation: {missing_err}"
        );

        let file_path = td.path().join("not-a-dir.txt");
        fs::write(&file_path, "hello").unwrap();
        let file_err = run_init(&file_path, &opts).unwrap_err();
        assert_eq!(crate::output::error_code(&file_err), "invalid_repo");
        assert!(
            file_err.to_string().contains("not a directory"),
            "file repo error must explain path is not a directory: {file_err}"
        );
    }

    #[test]
    fn init_claude_hook_merges_non_destructively_and_is_idempotent() {
        let td = tempfile::tempdir().unwrap();
        let repo = td.path().join("HookApp");
        fs::create_dir_all(repo.join("HookApp.xcodeproj/xcshareddata/xcschemes")).unwrap();
        fs::write(
            repo.join("HookApp.xcodeproj/project.pbxproj"),
            "// !$*UTF8*$!\n{}\n",
        )
        .unwrap();
        fs::write(
            repo.join("HookApp.xcodeproj/xcshareddata/xcschemes/HookApp.xcscheme"),
            "<Scheme/>\n",
        )
        .unwrap();

        // Pre-populate `.claude/settings.local.json` with existing user keys and hooks.
        let settings_path = repo.join(".claude/settings.local.json");
        let command = claude_hook_command(None);
        assert_eq!(command, "xcloom __agent-hook");
        fs::create_dir_all(settings_path.parent().unwrap()).unwrap();
        fs::write(
            &settings_path,
            serde_json::to_string_pretty(&json!({
                "model": "claude-sonnet-4-6",
                "permissions": {
                    "allow": ["Bash(git status)"]
                },
                "hooks": {
                    "PreToolUse": [
                        {
                            "matcher": "Bash",
                            "hooks": [{ "type": "command", "command": "echo pre" }]
                        }
                    ],
                    "PostToolUse": [
                        {
                            "matcher": "Write",
                            "hooks": [{ "type": "command", "command": "echo user-post" }]
                        }
                    ]
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let opts = InitOptions {
            github_actions: false,
            force: true,
            lsp: false,
            merge_drivers: false,
            scheme: None,
            no_generate: true,
            json: false,
        };
        let orig_text = fs::read_to_string(&settings_path).unwrap();
        run_init_with_claude_hook(&repo, &opts, true).unwrap();

        let merged: Value =
            serde_json::from_str(&fs::read_to_string(&settings_path).unwrap()).unwrap();
        assert_eq!(merged["model"], "claude-sonnet-4-6");
        assert_eq!(merged["permissions"]["allow"][0], "Bash(git status)");
        assert_eq!(
            merged["hooks"]["PreToolUse"][0]["hooks"][0]["command"],
            "echo pre"
        );
        let post = merged["hooks"]["PostToolUse"].as_array().unwrap();
        assert_eq!(
            post.len(),
            2,
            "must preserve existing PostToolUse hook and append XCLoom hook"
        );
        assert_eq!(post[0]["hooks"][0]["command"], "echo user-post");
        assert_eq!(post[1]["matcher"], CLAUDE_POST_TOOL_USE_MATCHER);
        assert_eq!(
            post[1]["hooks"][0]["command"].as_str(),
            Some(command.as_str())
        );
        // Key order is kept and the previous file is backed up.
        let text = fs::read_to_string(&settings_path).unwrap();
        let order = |t: &str| {
            let mut keys = ["\"model\"", "\"permissions\"", "\"hooks\""];
            keys.sort_by_key(|k| t.find(k).unwrap());
            keys
        };
        assert_eq!(order(&text), order(&orig_text));
        let backups = || {
            fs::read_dir(repo.join(".claude"))
                .unwrap()
                .flatten()
                .filter(|e| {
                    e.file_name()
                        .to_string_lossy()
                        .starts_with("settings.local.json.xcloom-backup-")
                })
                .count()
        };
        assert_eq!(backups(), 1);

        // Re-running must be idempotent (no duplicate PostToolUse entries, no second backup).
        run_init_with_claude_hook(&repo, &opts, true).unwrap();
        assert_eq!(backups(), 1);
        let merged_again: Value =
            serde_json::from_str(&fs::read_to_string(&settings_path).unwrap()).unwrap();
        assert_eq!(
            merged_again["hooks"]["PostToolUse"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        // The same command also runs on UserPromptSubmit (unread device feedback), with no
        // matcher, once.
        let prompt = merged_again["hooks"]["UserPromptSubmit"]
            .as_array()
            .unwrap();
        assert_eq!(prompt.len(), 1, "{prompt:?}");
        assert!(prompt[0].get("matcher").is_none());
        assert_eq!(
            prompt[0]["hooks"][0]["command"].as_str(),
            Some(command.as_str())
        );

        // Legacy `xcloom hot --reload --quiet` / `hot --hook` entries and the same hook through
        // another binary path are replaced in place.
        fs::write(
            &settings_path,
            serde_json::to_string_pretty(&json!({
                "hooks": {
                    "PostToolUse": [
                        {
                            "matcher": "Edit|Write|MultiEdit",
                            "hooks": [{
                                "type": "command",
                                "command": "if [ -f .xcloom.json ]; then xcloom hot --reload --quiet 2>/dev/null || true; fi"
                            }]
                        }
                    ]
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let moved = claude_hook_command(Some(Path::new("/opt/x y/xcloom")));
        assert_eq!(moved, "'/opt/x y/xcloom' __agent-hook");
        for cmd in [command.as_str(), moved.as_str()] {
            install_claude_hooks(&repo, cmd).unwrap();
            let upgraded: Value =
                serde_json::from_str(&fs::read_to_string(&settings_path).unwrap()).unwrap();
            let up_post = upgraded["hooks"]["PostToolUse"].as_array().unwrap();
            assert_eq!(
                up_post.len(),
                1,
                "an XCLoom entry must be replaced in place"
            );
            assert_eq!(up_post[0]["hooks"][0]["command"].as_str(), Some(cmd));
            let up_prompt = upgraded["hooks"]["UserPromptSubmit"].as_array().unwrap();
            assert_eq!(up_prompt.len(), 1, "{up_prompt:?}");
            assert_eq!(up_prompt[0]["hooks"][0]["command"].as_str(), Some(cmd));
        }

        // Malformed `.claude/settings.json` fails cleanly without clobbering user content.
        fs::write(&settings_path, "{ not valid json").unwrap();
        let err = install_claude_hooks(&repo, &command).unwrap_err();
        assert_eq!(crate::output::error_code(&err), "invalid_claude_settings");
        assert_eq!(
            fs::read_to_string(&settings_path).unwrap(),
            "{ not valid json"
        );
    }

    #[test]
    fn init_github_actions_workflow_uses_detected_branch_and_scheme() {
        let wf = render_github_actions_workflow("v0.10.0", "My App", "develop");
        assert!(wf.contains("branches: [develop]"), "{wf}");
        assert!(
            wf.contains("permissions:\n  contents: read\n  id-token: write"),
            "{wf}"
        );
        assert!(
            wf.contains("uses: xcloom/xcloom/deploy/github-actions/xcloom@v0.10.0"),
            "{wf}"
        );
        assert!(wf.contains("url: https://cloud.xcloom.dev"), "{wf}");
        assert!(wf.contains("oidc: auto"), "{wf}");
        assert!(wf.contains("scheme: \"My App\""), "{wf}");
        assert!(!wf.contains("curl "), "{wf}");
    }

    #[test]
    fn init_persists_custom_configuration_and_omits_upload_symbols_false() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("custom-cfg-app");
        let xp = repo.join("CustomCfg.xcodeproj");
        let schemes = xp.join("xcshareddata/xcschemes");
        fs::create_dir_all(&schemes).unwrap();
        fs::write(
            xp.join("project.pbxproj"),
            r#"// !$*UTF8*$!
{
  archiveVersion = 1;
  objects = {
    111111111111111111111111 = {
      isa = PBXProject;
      buildConfigurationList = 222222222222222222222222;
      targets = (333333333333333333333333);
    };
    222222222222222222222222 = {
      isa = XCConfigurationList;
      buildConfigurations = (444444444444444444444444);
      defaultConfigurationName = Staging;
    };
    333333333333333333333333 = {
      isa = PBXNativeTarget;
      name = CustomCfg;
      productType = "com.apple.product-type.application";
      buildConfigurationList = 222222222222222222222222;
    };
    444444444444444444444444 = {
      isa = XCBuildConfiguration;
      name = Staging;
      buildSettings = {
        PRODUCT_BUNDLE_IDENTIFIER = "com.example.customcfg";
        SDKROOT = iphoneos;
      };
    };
  };
  rootObject = 111111111111111111111111;
}
"#,
        )
        .unwrap();
        fs::write(
            schemes.join("CustomCfg.xcscheme"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme LastUpgradeVersion="1600" version="1.7">
  <BuildAction><BuildActionEntries>
    <BuildActionEntry buildForRunning="YES">
      <BuildableReference BuildableName="CustomCfg.app" BlueprintName="CustomCfg" ReferencedContainer="container:CustomCfg.xcodeproj"/>
    </BuildActionEntry>
  </BuildActionEntries></BuildAction>
  <TestAction buildConfiguration="StagingTest"/>
  <LaunchAction buildConfiguration="Staging"/>
  <ArchiveAction buildConfiguration="StagingRelease"/>
</Scheme>
"#,
        )
        .unwrap();

        let opts = InitOptions {
            github_actions: false,
            force: false,
            lsp: false,
            merge_drivers: false,
            scheme: None,
            no_generate: true,
            json: true,
        };
        run_init(&repo, &opts).unwrap();
        let cfg_raw = fs::read_to_string(repo.join(".xcloom.json")).unwrap();
        let cfg_json: Value = serde_json::from_str(&cfg_raw).unwrap();
        assert_eq!(
            cfg_json["configuration"]["build"].as_str(),
            Some("Staging"),
            "LaunchAction custom configuration must be persisted: {cfg_raw}"
        );
        assert_eq!(
            cfg_json["configuration"]["test"].as_str(),
            Some("StagingTest"),
            "TestAction custom configuration must be persisted: {cfg_raw}"
        );
        assert_eq!(
            cfg_json["configuration"]["archive"].as_str(),
            Some("StagingRelease"),
            "ArchiveAction custom configuration must be persisted: {cfg_raw}"
        );
        assert_eq!(
            cfg_json["configuration"]["testflight"].as_str(),
            Some("StagingRelease"),
            "ArchiveAction custom configuration must also apply to testflight: {cfg_raw}"
        );
        assert!(
            cfg_json["export"].get("upload_symbols").is_none(),
            "P0-16: init must omit upload_symbols=false so archive/testflight default to true: {cfg_raw}"
        );

        // Parsed repo config + archive symbol default must resolve to upload_symbols=true.
        let mut parsed = xcloom_core::config::XCLoomRepoConfig::load_optional(&repo).unwrap();
        assert!(parsed.is_some());
        crate::build_flow::apply_default_archive_upload_symbols(
            &repo,
            None,
            false,
            "archive",
            false,
            &mut parsed,
        );
        assert!(
            parsed.unwrap().export.upload_symbols,
            "omitted upload_symbols must default to true for archive builds"
        );
    }

    #[test]
    fn detect_repo_mcp_clients_detects_antigravity_codex_and_cursor_via_app_home_and_path() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        let home = dir.path().join("home");
        let apps = dir.path().join("Applications");
        let bin = dir.path().join("bin");
        fs::create_dir_all(&repo).unwrap();
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&apps).unwrap();
        fs::create_dir_all(&bin).unwrap();

        let sys_agy = apps.join("Antigravity.app");
        let sys_cursor = apps.join("Cursor.app");

        // None present -> only Claude default.
        let none = detect_repo_mcp_clients_with(
            &repo,
            Some(&home),
            &[sys_agy.as_path()],
            &[sys_cursor.as_path()],
            None,
            None,
        );
        assert_eq!(none, vec![InitMcpClient::Claude], "{none:?}");

        // `/Applications/Antigravity.app` detects Antigravity.
        fs::create_dir_all(&sys_agy).unwrap();
        let via_agy_app = detect_repo_mcp_clients_with(
            &repo,
            Some(&home),
            &[sys_agy.as_path()],
            &[sys_cursor.as_path()],
            None,
            None,
        );
        assert!(
            via_agy_app.contains(&InitMcpClient::Antigravity),
            "{via_agy_app:?}"
        );
        fs::remove_dir_all(&sys_agy).unwrap();

        // `~/.gemini/config` detects Antigravity (2.0 / CLI).
        let home_gemini_cfg = home.join(".gemini/config");
        fs::create_dir_all(&home_gemini_cfg).unwrap();
        let via_agy_cfg = detect_repo_mcp_clients_with(
            &repo,
            Some(&home),
            &[sys_agy.as_path()],
            &[sys_cursor.as_path()],
            None,
            None,
        );
        assert!(
            via_agy_cfg.contains(&InitMcpClient::Antigravity),
            "{via_agy_cfg:?}"
        );
        fs::remove_dir_all(home.join(".gemini")).unwrap();

        // `~/.gemini/antigravity` detects Antigravity (IDE v1).
        fs::create_dir_all(home.join(".gemini/antigravity")).unwrap();
        let via_agy_v1 = detect_repo_mcp_clients_with(
            &repo,
            Some(&home),
            &[sys_agy.as_path()],
            &[sys_cursor.as_path()],
            None,
            None,
        );
        assert!(
            via_agy_v1.contains(&InitMcpClient::Antigravity),
            "{via_agy_v1:?}"
        );
        fs::remove_dir_all(home.join(".gemini")).unwrap();

        // `~/.codex` detects Codex.
        fs::create_dir_all(home.join(".codex")).unwrap();
        let via_codex_home = detect_repo_mcp_clients_with(
            &repo,
            Some(&home),
            &[sys_agy.as_path()],
            &[sys_cursor.as_path()],
            None,
            None,
        );
        assert!(
            via_codex_home.contains(&InitMcpClient::Codex),
            "{via_codex_home:?}"
        );
        fs::remove_dir_all(home.join(".codex")).unwrap();

        // `/Applications/Cursor.app` detects Cursor.
        fs::create_dir_all(&sys_cursor).unwrap();
        let via_app = detect_repo_mcp_clients_with(
            &repo,
            Some(&home),
            &[sys_agy.as_path()],
            &[sys_cursor.as_path()],
            None,
            None,
        );
        assert!(via_app.contains(&InitMcpClient::Cursor), "{via_app:?}");
        fs::remove_dir_all(&sys_cursor).unwrap();

        // `~/.cursor` detects Cursor.
        let home_cursor = home.join(".cursor");
        fs::create_dir_all(&home_cursor).unwrap();
        let via_home = detect_repo_mcp_clients_with(
            &repo,
            Some(&home),
            &[sys_agy.as_path()],
            &[sys_cursor.as_path()],
            None,
            None,
        );
        assert!(via_home.contains(&InitMcpClient::Cursor), "{via_home:?}");
        fs::remove_dir_all(&home_cursor).unwrap();

        // `<repo>/opencode.json` detects OpenCode.
        fs::write(repo.join("opencode.json"), "{}\n").unwrap();
        let via_oc_file = detect_repo_mcp_clients_with(
            &repo,
            Some(&home),
            &[sys_agy.as_path()],
            &[sys_cursor.as_path()],
            None,
            None,
        );
        assert!(
            via_oc_file.contains(&InitMcpClient::OpenCode),
            "{via_oc_file:?}"
        );
        fs::remove_file(repo.join("opencode.json")).unwrap();

        // `<repo>/.opencode` detects OpenCode.
        fs::create_dir_all(repo.join(".opencode")).unwrap();
        let via_oc_dir = detect_repo_mcp_clients_with(
            &repo,
            Some(&home),
            &[sys_agy.as_path()],
            &[sys_cursor.as_path()],
            None,
            None,
        );
        assert!(
            via_oc_dir.contains(&InitMcpClient::OpenCode),
            "{via_oc_dir:?}"
        );
        fs::remove_dir_all(repo.join(".opencode")).unwrap();

        // `~/.config/opencode` detects OpenCode.
        let home_opencode = home.join(".config/opencode");
        fs::create_dir_all(&home_opencode).unwrap();
        let via_oc_home = detect_repo_mcp_clients_with(
            &repo,
            Some(&home),
            &[sys_agy.as_path()],
            &[sys_cursor.as_path()],
            None,
            None,
        );
        assert!(
            via_oc_home.contains(&InitMcpClient::OpenCode),
            "{via_oc_home:?}"
        );
        fs::remove_dir_all(home.join(".config")).unwrap();

        // `agy`, `codex`, `cursor`, and `opencode` executables on PATH detect all four in priority order.
        for tool in ["agy", "codex", "cursor", "opencode"] {
            let tool_bin = bin.join(tool);
            fs::write(&tool_bin, "#!/bin/sh\n").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mut perms = fs::metadata(&tool_bin).unwrap().permissions();
                perms.set_mode(0o755);
                fs::set_permissions(&tool_bin, perms).unwrap();
            }
        }
        let via_path = detect_repo_mcp_clients_with(
            &repo,
            Some(&home),
            &[sys_agy.as_path()],
            &[sys_cursor.as_path()],
            None,
            Some(bin.as_os_str()),
        );
        assert_eq!(
            via_path,
            vec![
                InitMcpClient::Claude,
                InitMcpClient::Codex,
                InitMcpClient::Antigravity,
                InitMcpClient::Cursor,
                InitMcpClient::OpenCode,
            ],
            "{via_path:?}"
        );
    }
}
