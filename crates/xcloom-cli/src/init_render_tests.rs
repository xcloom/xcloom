use super::*;
use serde_json::json;

fn ctx<'a>(next: &'a [(String, &'a str)]) -> InitRenderContext<'a> {
    InitRenderContext {
        repo: Path::new("/work/App"),
        home: Some(Path::new("/Users/dev")),
        color: false,
        next_steps: next,
        optional_steps: &[],
    }
}

fn report() -> Value {
    json!({
        "dry_run": false,
        "config_path": "/work/App/.xcloom.json",
        "config_status": "written",
        "project": "App.xcodeproj",
        "scheme": "App",
        "scheme_source": "pbxproj_app_target",
        "scheme_guessed": false,
        "github_actions": { "status": "skipped" },
        "lsp": { "status": "skipped" },
        "mcp": { "status": "installed", "clients": [
            { "client": "claude", "path": "/work/App/.mcp.json", "status": "installed" },
        ] },
        "skills": { "status": "installed", "dirs": ["/Users/dev/.claude/skills"] },
        "claude_hook": { "status": "installed", "path": "/work/App/.claude/settings.local.json" },
        "merge_drivers": { "status": "installed" },
        "gitignore": { "status": "updated", "added": [".xcloom/"] },
        "doctor": null,
        "warnings": ["first warning"],
        "restart_required": true,
        "user_actions": [
            "Restart your agent in this folder so it loads the xcloom MCP server",
            "Approve the xcloom server from .mcp.json when Claude Code asks"
        ],
    })
}

#[test]
fn paths_are_relative_in_the_repo_and_tilde_in_home() {
    let repo = Path::new("/work/App");
    let home = Some(Path::new("/Users/dev"));
    assert_eq!(display_path("/work/App/.mcp.json", repo, home), ".mcp.json");
    assert_eq!(
        display_path("/Users/dev/.claude/skills", repo, home),
        "~/.claude/skills"
    );
    assert_eq!(display_path("/work/App", repo, home), "/work/App");
    assert_eq!(
        display_path("/work/AppOther/x", repo, home),
        "/work/AppOther/x"
    );
}

#[test]
fn one_header_then_aligned_rows_without_the_command_prefix() {
    let next = vec![("xcloom build".to_string(), "build the detected scheme")];
    let out = render_init_human(&report(), &ctx(&next));
    assert_eq!(
        out.head,
        "Set up XCLoom for project App.xcodeproj, scheme `App` from the project's application targets\n"
    );
    assert_eq!(out.warnings, ["first warning"]);
    let expected = concat!(
        "  ✓ config        wrote .xcloom.json\n",
        "  ✓ MCP server    registered for claude (.mcp.json)\n",
        "  ✓ agent skills  installed in ~/.claude/skills\n",
        "  ✓ Claude hook   added to .claude/settings.local.json (hot reload after edits)\n",
        "  ✓ merge drivers set up for .pbxproj and .xcstrings in .git (not committed)\n",
        "  ✓ .gitignore    added .xcloom/\n",
        "\n",
        "Your turn:\n",
        "  Restart your agent in this folder so it loads the xcloom MCP server.\n",
        "  Approve the xcloom server from .mcp.json when Claude Code asks.\n",
        "\n",
        "Next steps:\n",
        "  xcloom build  # build the detected scheme\n",
    );
    assert_eq!(out.body, expected);
}

#[test]
fn guessed_scheme_asks_to_verify_instead_of_shouting() {
    let mut r = report();
    r["scheme_guessed"] = json!(true);
    let out = render_init_human(&r, &ctx(&[]));
    assert!(
        out.head
            .ends_with("(auto-selected; verify in .xcloom.json)\n"),
        "{}",
        out.head
    );
    assert!(!out.head.contains("GUESSED"));
}

#[test]
fn dry_run_says_would_and_skips_the_restart_note() {
    let mut r = report();
    r["dry_run"] = json!(true);
    r["config_status"] = json!("kept");
    let out = render_init_human(&r, &ctx(&[]));
    assert!(
        out.head.starts_with("Dry run, nothing written:"),
        "{}",
        out.head
    );
    assert!(
        out.body
            .contains("  • config        would keep .xcloom.json unchanged"),
        "{}",
        out.body
    );
    assert!(
        out.body.contains("would register for claude"),
        "{}",
        out.body
    );
    assert!(!out.body.contains("Restart"), "{}", out.body);
}

#[test]
fn skipped_steps_and_doctor_blockers_are_listed() {
    let mut r = report();
    r["claude_hook"] = json!({ "status": "skipped", "reason": "--skip-claude-hook" });
    r["merge_drivers"] = json!({ "status": "skipped", "reason": "not a git repository" });
    r["doctor"] = json!({
        "status": "fail",
        "summary": "1 critical issue(s), 0 warning(s)",
        "failures": [{ "message": "xcodebuild not found" }],
    });
    let out = render_init_human(&r, &ctx(&[]));
    assert!(out
        .body
        .contains("  - Claude hook   skipped (--skip-claude-hook)\n"));
    assert!(out
        .body
        .contains("  - merge drivers skipped (not a git repository)\n"));
    assert!(out.body.contains(
        "  ✗ doctor        1 critical issue(s), 0 warning(s)\n                  xcodebuild not found\n"
    ));
}

#[test]
fn marks_are_colored_only_when_allowed() {
    let mut c = ctx(&[]);
    c.color = true;
    let out = render_init_human(&report(), &c);
    assert!(out.body.contains("\x1b[32m✓\x1b[0m config"), "{}", out.body);
    assert!(!out.head.contains('\x1b'));
}
