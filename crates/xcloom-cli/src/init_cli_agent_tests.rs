//! `xcloom init` against a temporary home directory and git repository: what it leaves in
//! `git status`, the Claude Code hook, skills in the home directory, and `--dry-run`.

use super::*;
use clap::Parser;
use std::collections::BTreeMap;
use std::process::Output;

const EXE: &str = "/opt/xcloom/bin/xcloom";

fn git(repo: &Path, args: &[&str]) -> Output {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        // The developer's global excludes and hooks must not change what the test sees.
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}: {out:?}");
    out
}

/// A committed git repository holding a minimal Xcode project with a shared scheme.
fn app_repo(root: &Path, name: &str) -> PathBuf {
    let repo = root.join(name);
    let proj = repo.join(format!("{name}.xcodeproj"));
    fs::create_dir_all(proj.join("xcshareddata/xcschemes")).unwrap();
    fs::write(proj.join("project.pbxproj"), "// !$*UTF8*$!\n{}\n").unwrap();
    fs::write(
        proj.join(format!("xcshareddata/xcschemes/{name}.xcscheme")),
        "<Scheme/>\n",
    )
    .unwrap();
    fs::write(repo.join(".gitignore"), "DerivedData/\n").unwrap();
    git(&repo, &["init", "-q"]);
    // `git commit` and `git status` may start a detached `git maintenance run --auto`, whose
    // `.git/objects/maintenance.lock` would show up in a dry run's before/after snapshots.
    git(&repo, &["config", "maintenance.auto", "false"]);
    git(&repo, &["config", "gc.auto", "0"]);
    git(&repo, &["add", "-A"]);
    git(
        &repo,
        &[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.com",
            "commit",
            "-qm",
            "init",
        ],
    );
    repo
}

fn env_with_claude(home: &Path) -> InitEnv {
    fs::create_dir_all(home.join(".claude")).unwrap();
    InitEnv {
        home: Some(home.to_path_buf()),
        xcloom_exe: Some(PathBuf::from(EXE)),
        ..InitEnv::default()
    }
}

fn opts() -> InitOptions {
    InitOptions {
        github_actions: false,
        force: false,
        lsp: false,
        merge_drivers: false,
        scheme: None,
        no_generate: true,
        json: true,
    }
}

fn quiet() -> InitHookArgs {
    InitHookArgs {
        skip_doctor: true,
        ..InitHookArgs::default()
    }
}

fn porcelain(repo: &Path) -> Vec<String> {
    let out = git(repo, &["status", "--porcelain", "--untracked-files=all"]);
    let mut lines: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_string)
        .collect();
    lines.sort();
    lines
}

/// Every file and directory under `root` with its bytes (`.git/index` excluded: `git status`
/// refreshes it).
fn snapshot(root: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for e in fs::read_dir(&dir).unwrap().flatten() {
            let p = e.path();
            let rel = p.strip_prefix(root).unwrap().to_path_buf();
            if rel == Path::new(".git/index") {
                continue;
            }
            if e.file_type().unwrap().is_dir() {
                out.insert(rel, None);
                stack.push(p);
            } else {
                out.insert(rel, Some(fs::read(&p).unwrap()));
            }
        }
    }
    out
}

fn hook_commands(settings: &Path) -> Vec<String> {
    let v: Value = serde_json::from_str(&fs::read_to_string(settings).unwrap()).unwrap();
    v["hooks"]["PostToolUse"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|e| e["hooks"].as_array().unwrap().clone())
        .map(|h| h["command"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn init_leaves_only_config_gitignore_and_mcp_json_in_git_status() {
    let td = tempfile::tempdir().unwrap();
    let home = td.path().join("home");
    let env = env_with_claude(&home);
    let repo = app_repo(td.path(), "Demo");

    run_init_in(&repo, &opts(), &quiet(), &env).unwrap();

    // `.xcloom.json` is the project config to commit; `.mcp.json` registers the MCP server for
    // everyone who opens the repository in Claude Code; `.gitignore` gains the local entries.
    assert_eq!(
        porcelain(&repo),
        [" M .gitignore", "?? .mcp.json", "?? .xcloom.json"]
    );
    let ignore = fs::read_to_string(repo.join(".gitignore")).unwrap();
    for entry in [".xcloom/", ".claude/settings.local.json*"] {
        assert!(ignore.lines().any(|l| l == entry), "{entry}: {ignore}");
    }

    // The hook sits in the personal settings file, which git ignores.
    let local = repo.join(".claude/settings.local.json");
    assert_eq!(hook_commands(&local), [format!("{EXE} __agent-hook")]);
    git(
        &repo,
        &["check-ignore", "-q", ".claude/settings.local.json"],
    );
    assert!(!repo.join(".claude/settings.json").exists());

    // Skills go to the home directory, not the repository.
    assert!(home.join(".claude/skills/xcloom/SKILL.md").is_file());
    for d in [
        ".claude/skills",
        ".agents",
        ".cursor",
        ".opencode",
        ".codex",
    ] {
        assert!(
            !repo.join(d).exists(),
            "{d} must not be created in the repository"
        );
    }

    // Merge drivers are configured in `.git` only.
    let attrs = fs::read_to_string(repo.join(".git/info/attributes")).unwrap();
    assert!(attrs.contains("merge=xcloom-pbxproj"), "{attrs}");
    assert!(!repo.join(".gitattributes").exists());
    let driver = git(&repo, &["config", "--get", "merge.xcloom-pbxproj.driver"]);
    assert!(!driver.stdout.is_empty());

    // A second run changes nothing: one hook, no second `.gitignore` block.
    let mut again = opts();
    again.force = true;
    run_init_in(&repo, &again, &quiet(), &env).unwrap();
    assert_eq!(hook_commands(&local), [format!("{EXE} __agent-hook")]);
    assert_eq!(fs::read_to_string(repo.join(".gitignore")).unwrap(), ignore);
}

#[test]
fn skip_claude_hook_and_missing_claude_leave_no_hook() {
    let td = tempfile::tempdir().unwrap();
    let home = td.path().join("home");
    let env = env_with_claude(&home);

    let repo = app_repo(td.path(), "NoHook");
    let mut extras = quiet();
    extras.skip_claude_hook = true;
    run_init_in(&repo, &opts(), &extras, &env).unwrap();
    assert!(!repo.join(".claude").exists());
    let ignore = fs::read_to_string(repo.join(".gitignore")).unwrap();
    assert!(!ignore.contains("settings.local.json"), "{ignore}");

    // Without Claude Code on the machine there is no hook and no Claude skills folder.
    let bare_home = td.path().join("bare-home");
    fs::create_dir_all(&bare_home).unwrap();
    let bare = InitEnv {
        home: Some(bare_home.clone()),
        xcloom_exe: Some(PathBuf::from(EXE)),
        ..InitEnv::default()
    };
    let repo = app_repo(td.path(), "NoClaude");
    run_init_in(&repo, &opts(), &quiet(), &bare).unwrap();
    assert!(!repo.join(".claude").exists());
    assert!(!bare_home.join(".claude").exists());
    assert!(bare_home.join(".agents/skills/xcloom/SKILL.md").is_file());
}

#[test]
fn repo_skills_copies_skills_into_the_repository() {
    let td = tempfile::tempdir().unwrap();
    let home = td.path().join("home");
    let env = env_with_claude(&home);
    let repo = app_repo(td.path(), "Vendored");
    let mut extras = quiet();
    extras.repo_skills = true;
    run_init_in(&repo, &opts(), &extras, &env).unwrap();
    assert!(repo.join(".claude/skills/xcloom/SKILL.md").is_file());
    assert!(!home.join(".claude/skills").exists());
}

#[test]
fn dry_run_writes_nothing_in_the_repository_or_home() {
    let td = tempfile::tempdir().unwrap();
    let home = td.path().join("home");
    let env = env_with_claude(&home);
    let repo = app_repo(td.path(), "Preview");
    let repo_before = snapshot(&repo);
    let home_before = snapshot(&home);

    let mut extras = quiet();
    extras.dry_run = true;
    run_init_in(&repo, &opts(), &extras, &env).unwrap();

    assert_eq!(snapshot(&repo), repo_before);
    assert_eq!(snapshot(&home), home_before);
    assert!(porcelain(&repo).is_empty());
}

#[test]
fn merge_drivers_flags_conflict_and_the_old_spelling_still_parses() {
    let parse = |args: &[&str]| crate::Cli::try_parse_from(args);
    assert!(parse(&["xcloom", "init", "--merge-drivers"]).is_ok());
    assert!(parse(&["xcloom", "init", "--claude-hook"]).is_ok());
    let err = parse(&["xcloom", "init", "--merge-drivers", "--skip-merge-drivers"])
        .err()
        .unwrap();
    assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
    let help = <crate::Cli as clap::CommandFactory>::command()
        .find_subcommand_mut("init")
        .unwrap()
        .render_long_help()
        .to_string();
    for shown in [
        "--skip-merge-drivers",
        "--skip-claude-hook",
        "--repo-skills",
    ] {
        assert!(help.contains(shown), "{shown}");
    }
    for hidden in ["--merge-drivers ", "--claude-hook "] {
        assert!(!help.contains(hidden), "{hidden} should be hidden");
    }
}

/// Adding the hook to an existing `.claude/settings.local.json` (which can hold API keys) backs
/// the old file up where `git add -A` cannot stage it, and keeps the user's own settings.
#[test]
fn hook_backup_of_private_local_settings_is_never_stageable() {
    let td = tempfile::tempdir().unwrap();
    let home = td.path().join("home");
    let env = env_with_claude(&home);
    let repo = app_repo(td.path(), "Demo");
    let secret = "private-value-from-the-user";
    fs::create_dir_all(repo.join(".claude")).unwrap();
    let original = format!("{{\n  \"env\": {{ \"MY_SERVICE_TOKEN\": \"{secret}\" }}\n}}\n");
    fs::write(repo.join(".claude/settings.local.json"), &original).unwrap();

    run_init_in(&repo, &opts(), &quiet(), &env).unwrap();

    assert_eq!(
        porcelain(&repo),
        [" M .gitignore", "?? .mcp.json", "?? .xcloom.json"]
    );
    let staged = git(&repo, &["add", "-A", "--dry-run"]);
    let staged = String::from_utf8_lossy(&staged.stdout);
    assert!(!staged.contains("backup"), "{staged}");
    assert!(!staged.contains("settings.local"), "{staged}");

    // The settings keep the secret and gain the hook; nothing sits next to them.
    let local = repo.join(".claude/settings.local.json");
    assert!(fs::read_to_string(&local).unwrap().contains(secret));
    assert_eq!(hook_commands(&local), [format!("{EXE} __agent-hook")]);
    let beside: Vec<_> = fs::read_dir(repo.join(".claude"))
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(beside, ["settings.local.json"]);

    // The backup is owner-only under `.xcloom/backups/`, which ignores itself.
    let backups: Vec<PathBuf> = fs::read_dir(repo.join(".xcloom/backups"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .contains(".xcloom-backup-")
        })
        .collect();
    assert_eq!(backups.len(), 1, "{backups:?}");
    assert_eq!(fs::read_to_string(&backups[0]).unwrap(), original);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&backups[0]).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    let rel = backups[0]
        .strip_prefix(&repo)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    git(&repo, &["check-ignore", "-q", &rel]);
}

/// Only commands XCLoom wrote count as its hook; a user's own command that calls xcloom stays.
#[test]
fn only_hook_commands_xcloom_wrote_are_replaced() {
    for ours in [
        "/opt/homebrew/bin/xcloom __agent-hook",
        "'/Users/me/My Tools/xcloom' __agent-hook",
        LEGACY_CLAUDE_POST_TOOL_USE_COMMANDS[1],
    ] {
        assert!(is_xcloom_hook_command(ours), "{ours}");
    }
    for theirs in [
        "./my.sh && xcloom hot --reload",
        "xcloom hot --hook --quiet",
        "/usr/local/bin/notxcloom __agent-hook",
        "xcloom __agent-hook && say done",
        "echo user-post",
    ] {
        assert!(!is_xcloom_hook_command(theirs), "{theirs}");
    }
}

/// A team repository with its `.xcloom.json` committed, deliberately formatted and keyed the way
/// `init` would never write it, so any rewrite shows up byte for byte.
fn cloned_team_repo(root: &Path, name: &str) -> (PathBuf, Vec<u8>) {
    let repo = app_repo(root, name);
    let config = format!(
        "{{\"scheme\":\"{name}\",   \"project\":\"{name}.xcodeproj\",\n\"team_note\": \"kept by the team\"}}\n"
    )
    .into_bytes();
    fs::write(repo.join(".xcloom.json"), &config).unwrap();
    git(&repo, &["add", "-A"]);
    git(
        &repo,
        &[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.com",
            "commit",
            "-qm",
            "config",
        ],
    );
    (repo, config)
}

/// Claude Code plus Cursor, which is installed on the machine but has no folder in the repo.
fn env_with_claude_and_cursor(home: &Path) -> InitEnv {
    fs::create_dir_all(home.join(".cursor")).unwrap();
    env_with_claude(home)
}

#[test]
fn existing_config_is_kept_and_every_integration_is_still_installed() {
    let td = tempfile::tempdir().unwrap();
    let home = td.path().join("home");
    let env = env_with_claude_and_cursor(&home);
    let (repo, config) = cloned_team_repo(td.path(), "Team");

    let out = build_init_report(&repo, &opts(), &quiet(), &env).unwrap();

    assert_eq!(fs::read(repo.join(".xcloom.json")).unwrap(), config);
    assert_eq!(out.report["config_status"], "kept");
    assert_eq!(out.report["config_preserved"], true);
    assert_eq!(out.report["scheme"], "Team");
    assert_eq!(out.report["scheme_source"], "existing_config");
    assert!(out.failure.is_none());
    // Everything a fresh init sets up, and nothing staged except the two files a fresh init
    // adds besides its config.
    assert_eq!(porcelain(&repo), [" M .gitignore", "?? .mcp.json"]);
    let mcp: Value =
        serde_json::from_str(&fs::read_to_string(repo.join(".mcp.json")).unwrap()).unwrap();
    assert!(mcp["mcpServers"]["xcloom"].is_object(), "{mcp}");
    assert_eq!(
        hook_commands(&repo.join(".claude/settings.local.json")),
        [format!("{EXE} __agent-hook")]
    );
    assert!(home.join(".claude/skills/xcloom/SKILL.md").is_file());
    let driver = git(&repo, &["config", "--get", "merge.xcloom-pbxproj.driver"]);
    assert!(!driver.stdout.is_empty());
    let ignore = fs::read_to_string(repo.join(".gitignore")).unwrap();
    assert!(ignore.lines().any(|l| l == ".xcloom/"), "{ignore}");
    // Another editor's global config is an optional step, never a next step.
    let optional: Vec<&str> = out.optional_steps.iter().map(|(c, _)| c.as_str()).collect();
    assert!(
        optional.contains(&"xcloom mcp install --cursor --global"),
        "{optional:?}"
    );
    assert!(!out.report["next_steps"].to_string().contains("--cursor"));

    // The human report says the config was kept, in one line, with short paths.
    let text = crate::init_render::render_init_human(
        &out.report,
        &crate::init_render::InitRenderContext {
            repo: &out.repo_real,
            home: Some(&home),
            color: false,
            next_steps: &out.next_steps,
            optional_steps: &out.optional_steps,
        },
    );
    let all = format!("{}{}", text.head, text.body);
    assert_eq!(all.matches(".xcloom.json unchanged").count(), 1, "{all}");
    assert!(
        all.contains("  ✓ config        kept .xcloom.json unchanged"),
        "{all}"
    );
    assert!(all.contains("~/.claude/skills"), "{all}");
    assert!(all.contains("claude (.mcp.json)"), "{all}");
    assert!(!all.contains("xcloom init:"), "{all}");
    let tmp = td.path().canonicalize().unwrap();
    assert!(!all.contains(tmp.to_str().unwrap()), "absolute path: {all}");
    assert!(
        !all.contains(td.path().to_str().unwrap()),
        "absolute path: {all}"
    );
}

#[test]
fn force_still_regenerates_an_existing_config() {
    let td = tempfile::tempdir().unwrap();
    let home = td.path().join("home");
    let env = env_with_claude(&home);
    let (repo, config) = cloned_team_repo(td.path(), "Team");

    let mut forced = opts();
    forced.force = true;
    let out = build_init_report(&repo, &forced, &quiet(), &env).unwrap();

    let now = fs::read(repo.join(".xcloom.json")).unwrap();
    assert_ne!(now, config);
    let v: Value = serde_json::from_slice(&now).unwrap();
    assert_eq!(v["scheme"], "Team");
    assert!(v.get("team_note").is_none(), "{v}");
    assert_eq!(out.report["config_status"], "written");
    assert_eq!(out.report["config_preserved"], false);
}

#[test]
fn dry_run_on_an_existing_config_writes_nothing() {
    let td = tempfile::tempdir().unwrap();
    let home = td.path().join("home");
    let env = env_with_claude_and_cursor(&home);
    let (repo, _) = cloned_team_repo(td.path(), "Team");
    let repo_before = snapshot(&repo);
    let home_before = snapshot(&home);

    let mut extras = quiet();
    extras.dry_run = true;
    let out = build_init_report(&repo, &opts(), &extras, &env).unwrap();

    assert_eq!(snapshot(&repo), repo_before);
    assert_eq!(snapshot(&home), home_before);
    assert!(porcelain(&repo).is_empty());
    assert_eq!(out.report["config_status"], "kept");
    assert!(out.report["written"].as_array().unwrap().is_empty());
}

/// Antigravity's hint appears once, under Next steps, and the `.mcp.json` approval sentence
/// only when Claude Code is one of the configured clients.
#[test]
fn human_report_names_antigravity_once_and_claude_approval_only_for_claude() {
    let td = tempfile::tempdir().unwrap();
    let home = td.path().join("home");
    let env = env_with_claude(&home);
    let render = |out: &InitOutcome| {
        let t = crate::init_render::render_init_human(
            &out.report,
            &crate::init_render::InitRenderContext {
                repo: &out.repo_real,
                home: Some(&home),
                color: false,
                next_steps: &out.next_steps,
                optional_steps: &out.optional_steps,
            },
        );
        format!("{}{}", t.head, t.body)
    };

    let repo = app_repo(td.path(), "Cursorish");
    let mut extras = quiet();
    extras.mcp_clients = Some("cursor,antigravity".to_string());
    let out = build_init_report(&repo, &opts(), &extras, &env).unwrap();
    let text = render(&out);
    assert_eq!(
        text.matches("xcloom mcp install --antigravity").count(),
        1,
        "{text}"
    );
    assert!(text.contains("cursor (.cursor/mcp.json)"), "{text}");
    assert!(text.contains("Restart your agent"), "{text}");
    assert!(!text.contains("when Claude Code asks"), "{text}");

    let repo = app_repo(td.path(), "Claudish");
    let out = build_init_report(&repo, &opts(), &quiet(), &env).unwrap();
    assert!(render(&out)
        .contains("  Approve the xcloom server from .mcp.json when Claude Code asks.\n"));
}

/// `git init` plus one commit of everything in `repo`.
fn commit_all(repo: &Path) {
    git(repo, &["init", "-q"]);
    git(repo, &["config", "maintenance.auto", "false"]);
    git(repo, &["config", "gc.auto", "0"]);
    git(repo, &["add", "-A"]);
    git(
        repo,
        &[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.com",
            "commit",
            "-qm",
            "init",
        ],
    );
}

/// An XcodeGen repository before `xcodegen generate`: `project.yml` and sources, no `.xcodeproj`.
fn xcodegen_repo(root: &Path, name: &str, spec: &str) -> PathBuf {
    let repo = root.join(name);
    fs::create_dir_all(repo.join("App")).unwrap();
    fs::write(repo.join("App/App.swift"), "import SwiftUI\n").unwrap();
    fs::write(repo.join("project.yml"), spec).unwrap();
    commit_all(&repo);
    repo
}

const SPEC_ONE_APP: &str = "name: Touch\ntargets:\n  Touch:\n    type: application\n    platform: iOS\n    sources: [App]\n  TouchTests:\n    type: bundle.unit-test\n    platform: iOS\n";

fn render_all(out: &InitOutcome, home: &Path) -> String {
    let t = crate::init_render::render_init_human(
        &out.report,
        &crate::init_render::InitRenderContext {
            repo: &out.repo_real,
            home: Some(home),
            color: false,
            next_steps: &out.next_steps,
            optional_steps: &out.optional_steps,
        },
    );
    format!("{}{}", t.head, t.body)
}

fn claude_running(home: &Path) -> InitEnv {
    InitEnv {
        current_agent: Some(InitMcpClient::Claude),
        ..env_with_claude(home)
    }
}

#[test]
fn restart_is_required_only_when_an_mcp_config_really_changed() {
    let td = tempfile::tempdir().unwrap();
    let home = td.path().join("home");
    let env = claude_running(&home);
    let repo = app_repo(td.path(), "Again");

    let mut dry = quiet();
    dry.dry_run = true;
    let out = build_init_report(&repo, &opts(), &dry, &env).unwrap();
    assert_eq!(
        out.report["restart_required"], false,
        "dry run writes nothing"
    );
    assert_eq!(out.report["user_actions"], json!([]));
    assert!(!render_all(&out, &home).contains("Restart"));

    let out = build_init_report(&repo, &opts(), &quiet(), &env).unwrap();
    assert_eq!(out.report["restart_required"], true);
    assert_eq!(
        out.report["user_actions"],
        json!([
            "Restart Claude Code in this folder so it loads the xcloom MCP server",
            "Approve the xcloom server from .mcp.json when Claude Code asks"
        ])
    );
    let text = render_all(&out, &home);
    assert!(
        text.contains("Your turn:\n  Restart Claude Code in this folder"),
        "{text}"
    );

    // A second run finds every MCP config as it was: nothing to restart for.
    let out = build_init_report(&repo, &opts(), &quiet(), &env).unwrap();
    let clients = out.report["mcp"]["clients"].as_array().unwrap();
    assert!(!clients.is_empty());
    assert!(clients.iter().all(|c| c["changed"] == false), "{clients:?}");
    assert_eq!(out.report["restart_required"], false);
    assert_eq!(out.report["user_actions"], json!([]));
}

#[test]
fn current_agent_comes_from_the_variables_each_agent_sets() {
    let lookup = |pairs: &'static [(&'static str, &'static str)]| {
        move |k: &str| {
            pairs
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| std::ffi::OsString::from(*v))
        }
    };
    for (pairs, want) in [
        (&[("CLAUDECODE", "1")][..], Some(InitMcpClient::Claude)),
        (
            &[("CODEX_THREAD_ID", "019a-thread")][..],
            Some(InitMcpClient::Codex),
        ),
        (&[("CURSOR_AGENT", "1")][..], Some(InitMcpClient::Cursor)),
        (&[("OPENCODE", "1")][..], Some(InitMcpClient::OpenCode)),
        (
            &[("ANTIGRAVITY_CONVERSATION_ID", "c-1")][..],
            Some(InitMcpClient::Antigravity),
        ),
        (&[("CLAUDECODE", "0")][..], None),
        (&[("CODEX_THREAD_ID", "")][..], None),
        (&[("TERM_PROGRAM", "vscode")][..], None),
        (&[][..], None),
    ] {
        assert_eq!(detect_current_agent(lookup(pairs)), want, "{pairs:?}");
    }
}

#[test]
fn inside_claude_code_other_editors_get_only_optional_steps() {
    let td = tempfile::tempdir().unwrap();
    let home = td.path().join("home");
    let apps = td.path().join("Applications");
    fs::create_dir_all(apps.join("Cursor.app")).unwrap();
    fs::create_dir_all(apps.join("Antigravity.app")).unwrap();
    let env = InitEnv {
        applications: vec![apps],
        ..claude_running(&home)
    };
    let repo = app_repo(td.path(), "Focus");

    let out = build_init_report(&repo, &opts(), &quiet(), &env).unwrap();

    assert_eq!(out.report["current_agent"], "claude");
    assert_eq!(
        out.report["next_steps"],
        json!(["xcloom build", "xcloom test"])
    );
    assert_eq!(
        out.report["optional_steps"],
        json!([
            "xcloom mcp install --antigravity",
            "xcloom mcp install --cursor --global"
        ])
    );
    // Skills only for Claude Code; Cursor's and Antigravity's folders stay untouched.
    assert!(home.join(".claude/skills/xcloom/SKILL.md").is_file());
    assert!(!home.join(".cursor").exists());
    assert!(!home.join(".gemini").exists());
    let text = render_all(&out, &home);
    assert!(
        text.contains(
            "Optional, for other editors on this machine:\n  xcloom mcp install --antigravity"
        ),
        "{text}"
    );
}

#[test]
fn inside_codex_init_configures_codex_and_says_to_trust_the_folder() {
    let td = tempfile::tempdir().unwrap();
    let home = td.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let env = InitEnv {
        home: Some(home.clone()),
        xcloom_exe: Some(PathBuf::from(EXE)),
        current_agent: Some(InitMcpClient::Codex),
        ..InitEnv::default()
    };
    let repo = app_repo(td.path(), "Codexy");

    let out = build_init_report(&repo, &opts(), &quiet(), &env).unwrap();

    assert!(repo.join(".codex/config.toml").is_file());
    assert!(
        !repo.join(".mcp.json").exists(),
        "Claude Code is not in use"
    );
    assert!(!repo.join(".claude").exists());
    assert_eq!(out.report["claude_hook"]["status"], "skipped");
    let actions = out.report["user_actions"].as_array().unwrap();
    assert_eq!(
        actions[0],
        "Restart Codex in this folder so it loads the xcloom MCP server"
    );
    assert!(
        actions
            .iter()
            .any(|a| a.as_str().unwrap().contains("trusted projects")),
        "{actions:?}"
    );
}

/// No `CLAUDECODE` and no `.claude` folder: no Claude Code hook, even with a `claude` binary on
/// `PATH` and a `~/.claude.json` (both used to count as Claude Code).
#[test]
fn outside_claude_code_init_never_writes_claude_local_settings() {
    let td = tempfile::tempdir().unwrap();
    let home = td.path().join("home");
    fs::create_dir_all(&home).unwrap();
    fs::write(home.join(".claude.json"), "{}").unwrap();
    let bin = td.path().join("bin");
    fs::create_dir_all(&bin).unwrap();
    let claude = bin.join("claude");
    fs::write(&claude, "#!/bin/sh\n").unwrap();
    fs::set_permissions(&claude, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let env = InitEnv {
        home: Some(home.clone()),
        path_env: Some(bin.into_os_string()),
        xcloom_exe: Some(PathBuf::from(EXE)),
        ..InitEnv::default()
    };
    let repo = app_repo(td.path(), "Terminal");

    let out = build_init_report(&repo, &opts(), &quiet(), &env).unwrap();

    assert!(!repo.join(".claude").exists());
    assert!(!home.join(".claude").exists());
    assert_eq!(out.report["claude_hook"]["status"], "skipped");
    let ignore = fs::read_to_string(repo.join(".gitignore")).unwrap();
    assert!(!ignore.contains("settings.local.json"), "{ignore}");
}

#[test]
fn swiftpm_package_gets_no_pbxproj_merge_driver_or_project_version() {
    let td = tempfile::tempdir().unwrap();
    let home = td.path().join("home");
    let env = claude_running(&home);
    let repo = td.path().join("Tool");
    fs::create_dir_all(repo.join("Sources/Tool")).unwrap();
    fs::write(
        repo.join("Package.swift"),
        "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"Tool\", products: [.executable(name: \"Tool\", targets: [\"Tool\"])], targets: [.executableTarget(name: \"Tool\")])\n",
    )
    .unwrap();
    fs::write(repo.join("Sources/Tool/main.swift"), "print(1)\n").unwrap();
    commit_all(&repo);

    let out = build_init_report(&repo, &opts(), &quiet(), &env).unwrap();

    assert_eq!(out.report["project_kind"], "swiftpm");
    assert_eq!(out.report["merge_drivers"]["status"], "skipped");
    assert!(!repo.join(".git/info/attributes").exists());
    let cfg: Value =
        serde_json::from_str(&fs::read_to_string(repo.join(".xcloom.json")).unwrap()).unwrap();
    assert!(cfg.get("version_placeholders").is_none(), "{cfg}");
    let all = fs::read_to_string(repo.join(".xcloom.json")).unwrap();
    assert!(!all.contains("CURRENT_PROJECT_VERSION"), "{all}");
    let text = render_all(&out, &home);
    assert!(
        text.starts_with("Set up XCLoom for SwiftPM package"),
        "{text}"
    );
}

#[test]
fn xcodegen_dry_run_plans_the_generator_and_reads_the_scheme_from_project_yml() {
    let td = tempfile::tempdir().unwrap();
    let home = td.path().join("home");
    let env = claude_running(&home);
    let repo = xcodegen_repo(td.path(), "touch-probe", SPEC_ONE_APP);
    let before = snapshot(&repo);

    let mut dry = quiet();
    dry.dry_run = true;
    let out = build_init_report(&repo, &opts(), &dry, &env).unwrap();
    assert_eq!(snapshot(&repo), before);
    assert_eq!(out.report["project_kind"], "xcodegen");
    assert_eq!(out.report["generator_status"], "planned");
    assert_eq!(out.report["project_generator"], "xcodegen generate");
    assert_eq!(out.report["scheme"], "Touch");
    assert_eq!(out.report["scheme_source"], "xcodegen_app_target");
    let text = render_all(&out, &home);
    assert!(
        text.starts_with("Dry run, nothing written: XcodeGen project.yml, scheme `Touch` from project.yml's application targets"),
        "{text}"
    );
    assert!(
        text.contains("• generator     would run xcodegen generate"),
        "{text}"
    );
    assert!(!text.contains("SwiftPM"), "{text}");

    // `--scheme` keeps the project kind.
    let mut named = opts();
    named.scheme = Some("Touch".into());
    let out = build_init_report(&repo, &named, &dry, &env).unwrap();
    assert_eq!(out.report["project_kind"], "xcodegen");
    assert!(render_all(&out, &home).starts_with(
        "Dry run, nothing written: XcodeGen project.yml, scheme `Touch` from --scheme"
    ));

    // A spec whose app targets this reader cannot see still previews instead of failing.
    let repo = xcodegen_repo(td.path(), "included", "name: Inc\ninclude: [targets.yml]\n");
    let out = build_init_report(&repo, &opts(), &dry, &env).unwrap();
    assert_eq!(out.report["scheme"], Value::Null);
    assert_eq!(out.report["scheme_source"], "after_generator");
    assert!(render_all(&out, &home)
        .contains("XcodeGen project.yml, scheme detected after `xcodegen generate` runs"),);
}

/// `init --dry-run` and `build --dry-run` read one detection: same kind, same scheme.
#[test]
fn init_and_build_dry_runs_agree_on_an_xcodegen_repository() {
    let td = tempfile::tempdir().unwrap();
    let home = td.path().join("home");
    let env = claude_running(&home);
    let repo = xcodegen_repo(td.path(), "agree", SPEC_ONE_APP);
    let repo = repo.canonicalize().unwrap();

    let mut dry = quiet();
    dry.dry_run = true;
    let init = build_init_report(&repo, &opts(), &dry, &env)
        .unwrap()
        .report;

    let args = crate::BuildArgs {
        local: true,
        dry_run: true,
        ..Default::default()
    };
    let plan = crate::dry_run::build_plan(
        &args,
        "build",
        &repo,
        None,
        &crate::dry_run::Execution::LocalMac,
    )
    .unwrap();
    assert_eq!(plan["project_kind"], init["project_kind"]);
    assert_eq!(plan["project_kind"], "xcodegen");
    assert_eq!(plan["spec"], "project.yml");
    assert_eq!(plan["scheme"], init["scheme"]);
    let notes = plan["notes"].to_string();
    assert!(
        !notes.contains("no .xcworkspace/.xcodeproj found"),
        "{notes}"
    );
    assert!(notes.contains("without running xcodegen"), "{notes}");
}

/// A broken `.xcloom.json` fails `init` with the same `invalid_config` error and the same
/// `xcloom init --force` next step as `build`, for broken JSON and for JSON that is not an object.
#[test]
fn corrupt_existing_config_points_at_init_force_like_build() {
    for raw in ["{ \"scheme\": \"Team\",", "[]"] {
        let td = tempfile::tempdir().unwrap();
        let home = td.path().join("home");
        let env = env_with_claude(&home);
        let (repo, _) = cloned_team_repo(td.path(), "Team");
        fs::write(repo.join(".xcloom.json"), raw).unwrap();

        let err = build_init_report(&repo, &opts(), &quiet(), &env)
            .err()
            .unwrap_or_else(|| panic!("init accepted {raw:?}"));
        assert_eq!(crate::output::error_code(&err), "invalid_config", "{err:#}");
        assert_eq!(crate::output::error_exit_code(&err), 2);
        let next = crate::error_guidance::error_facts(&err)
            .next_command
            .unwrap_or_default();
        assert!(
            next.starts_with("xcloom init --force --repo "),
            "{raw:?}: {next}"
        );
        assert_eq!(fs::read_to_string(repo.join(".xcloom.json")).unwrap(), raw);
    }
}

/// A second `init` that changes nothing lists nothing under `written`, including the clone's
/// `info/attributes`, which the merge-driver step used to list on every run.
#[test]
fn idempotent_rerun_lists_nothing_as_written() {
    let td = tempfile::tempdir().unwrap();
    let home = td.path().join("home");
    let env = env_with_claude(&home);
    let repo = app_repo(td.path(), "Rerun");

    let first = build_init_report(&repo, &opts(), &quiet(), &env).unwrap();
    let first_written: Vec<&str> = first.report["written"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p.as_str().unwrap())
        .collect();
    assert!(
        first_written.iter().any(|p| p.ends_with("info/attributes")),
        "{first_written:?}"
    );
    let before = snapshot(&repo);

    let second = build_init_report(&repo, &opts(), &quiet(), &env).unwrap();
    assert_eq!(second.report["merge_drivers"]["status"], "installed");
    assert_eq!(second.report["written"], json!([]), "{}", second.report);
    assert_eq!(snapshot(&repo), before);
}
