use super::*;

const CMD: &str = "/opt/x y/xcloom";

#[test]
fn json_round_trip_keeps_order_scalars_and_indentation() {
    let src = "{\n    \"z\": 1e3,\n    \"a\": [true, null, \"\\u00e9\"],\n    \"m\": {}\n}\n";
    let node = parse_node(src).unwrap();
    let mut out = String::new();
    render(&node, &detect_indent(src), 0, &mut out);
    out.push('\n');
    assert_eq!(
        out,
        "{\n    \"z\": 1e3,\n    \"a\": [\n        true,\n        null,\n        \"\\u00e9\"\n    ],\n    \"m\": {}\n}\n"
    );
}

#[test]
fn json_install_then_uninstall_and_entry_extras_are_kept() {
    let src = "{\n  \"mcpServers\": {\n    \"xcloom\": {\n      \"type\": \"stdio\",\n      \"command\": \"/old\",\n      \"env\": {\"A\": \"1\"}\n    }\n  }\n}\n";
    let Edit::Write { text, status, .. } = edit_json(Some(src), Op::Install, CMD, "f").unwrap()
    else {
        panic!("expected a write");
    };
    assert_eq!(status, "updated");
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["mcpServers"]["xcloom"]["type"], "stdio");
    assert_eq!(v["mcpServers"]["xcloom"]["env"]["A"], "1");
    assert_eq!(v["mcpServers"]["xcloom"]["command"], CMD);
    assert!(text.find("\"type\"").unwrap() < text.find("\"command\"").unwrap());
    assert_eq!(
        edit_json(Some(&text), Op::Install, CMD, "f").unwrap(),
        Edit::Unchanged
    );

    let Edit::Write { text: removed, .. } =
        edit_json(Some(&text), Op::Uninstall, CMD, "f").unwrap()
    else {
        panic!("expected a write");
    };
    assert_eq!(removed, "{\n  \"mcpServers\": {}\n}\n");
    assert_eq!(
        edit_json(Some(&removed), Op::Uninstall, CMD, "f").unwrap(),
        Edit::NotPresent
    );
    assert_eq!(
        edit_json(None, Op::Uninstall, CMD, "f").unwrap(),
        Edit::NotPresent
    );
}

#[test]
fn json_errors_name_the_file_and_never_plan_a_write() {
    for bad in [
        "{\"a\" 1}",
        "{ /* open\n",
        "[]",
        "{\"mcpServers\": 3}",
        "{\"a\": \"x // not a comment\" 1}",
    ] {
        let err = edit_json(Some(bad), Op::Install, CMD, "/p/mcp.json")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("/p/mcp.json") && err.contains("\"xcloom\""),
            "{err}"
        );
    }
}

#[test]
fn toml_string_escaping_round_trips() {
    let nasty = "C:\\a \"b\"\n\u{1}é";
    let doc = parse_toml(&format!("k = {}\n", toml_str(nasty))).unwrap();
    assert_eq!(
        doc.as_table().get("k").and_then(|i| i.as_str()),
        Some(nasty)
    );
}

#[test]
fn toml_uninstall_keeps_neighbouring_comments_and_tables() {
    let src = "a = 1\n\n[mcp_servers.xcloom]\ncommand = \"x\"\nargs = [\"mcp\"]\n\n# about other\n[mcp_servers.other]\ncommand = \"o\"\n";
    let Edit::Write { text, .. } = edit_codex_toml(Some(src), Op::Uninstall, CMD, "f").unwrap()
    else {
        panic!("expected a write");
    };
    assert_eq!(
        text,
        "a = 1\n\n# about other\n[mcp_servers.other]\ncommand = \"o\"\n"
    );
}

#[test]
fn toml_inline_definition_is_refused_not_rewritten() {
    let src = "[mcp_servers]\nxcloom = { command = \"/old\", args = [\"mcp\"] }\n";
    assert!(edit_codex_toml(Some(src), Op::Install, CMD, "f").is_err());
    assert!(edit_codex_toml(Some(src), Op::Uninstall, CMD, "f").is_err());
    let same = "[mcp_servers]\nxcloom = { command = \"/opt/x y/xcloom\", args = [\"mcp\"] }\n";
    assert_eq!(
        edit_codex_toml(Some(same), Op::Install, CMD, "f").unwrap(),
        Edit::Unchanged
    );
}

#[test]
fn opencode_json_install_preserves_keys_schema_idempotent_and_uninstall() {
    // 1. Fresh opencode.json includes `$schema` and `"mcp"."xcloom"` with local array command.
    let Edit::Write { text, status, .. } =
        edit_json_with_spec(None, Op::Install, CMD, "opencode.json", OPENCODE_SPEC).unwrap()
    else {
        panic!("expected created write");
    };
    assert_eq!(status, "created");
    let fresh: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(fresh["$schema"], "https://opencode.ai/config.json");
    assert_eq!(fresh["mcp"]["xcloom"]["type"], "local");
    assert_eq!(fresh["mcp"]["xcloom"]["command"], json!([CMD, "mcp"]));
    assert_eq!(fresh["mcp"]["xcloom"]["enabled"], json!(true));
    assert_eq!(
        edit_json_with_spec(
            Some(&text),
            Op::Install,
            CMD,
            "opencode.json",
            OPENCODE_SPEC
        )
        .unwrap(),
        Edit::Unchanged
    );

    // 2. Existing file without `$schema`: inserts `$schema`, preserves top-level keys and existing mcp entries.
    let existing = "{\n  \"model\": \"anthropic/claude-sonnet-4-5\",\n  \"mcp\": {\n    \"other\": {\n      \"type\": \"remote\",\n      \"url\": \"https://mcp.example.com\"\n    }\n  }\n}\n";
    let Edit::Write {
        text: merged,
        status,
        ..
    } = edit_json_with_spec(
        Some(existing),
        Op::Install,
        CMD,
        "opencode.json",
        OPENCODE_SPEC,
    )
    .unwrap()
    else {
        panic!("expected updated write");
    };
    assert_eq!(status, "updated");
    let mv: Value = serde_json::from_str(&merged).unwrap();
    assert_eq!(mv["$schema"], "https://opencode.ai/config.json");
    assert_eq!(mv["model"], "anthropic/claude-sonnet-4-5");
    assert_eq!(mv["mcp"]["other"]["url"], "https://mcp.example.com");
    assert_eq!(mv["mcp"]["xcloom"]["type"], "local");
    assert_eq!(mv["mcp"]["xcloom"]["command"], json!([CMD, "mcp"]));
    assert_eq!(mv["mcp"]["xcloom"]["enabled"], json!(true));
    assert!(merged.find("\"model\"").unwrap() < merged.find("\"mcp\"").unwrap());

    // 3. Existing custom `$schema` and extra entry fields are preserved on update.
    let custom_schema = "{\n  \"$schema\": \"https://custom.example/opencode.json\",\n  \"mcp\": {\n    \"xcloom\": {\n      \"type\": \"local\",\n      \"command\": [\"/old/xcloom\", \"mcp\"],\n      \"enabled\": false,\n      \"timeout\": 10000\n    }\n  }\n}\n";
    let Edit::Write { text: updated, .. } = edit_json_with_spec(
        Some(custom_schema),
        Op::Install,
        CMD,
        "opencode.json",
        OPENCODE_SPEC,
    )
    .unwrap() else {
        panic!("expected updated write");
    };
    let uv: Value = serde_json::from_str(&updated).unwrap();
    assert_eq!(uv["$schema"], "https://custom.example/opencode.json");
    assert_eq!(uv["mcp"]["xcloom"]["command"], json!([CMD, "mcp"]));
    assert_eq!(uv["mcp"]["xcloom"]["enabled"], json!(true));
    assert_eq!(uv["mcp"]["xcloom"]["timeout"], json!(10000));

    // 4. Uninstall removes only `xcloom` from `mcp`, keeping `$schema` and other entries intact.
    let Edit::Write {
        text: removed,
        status,
        ..
    } = edit_json_with_spec(
        Some(&merged),
        Op::Uninstall,
        CMD,
        "opencode.json",
        OPENCODE_SPEC,
    )
    .unwrap()
    else {
        panic!("expected removed write");
    };
    assert_eq!(status, "removed");
    let rv: Value = serde_json::from_str(&removed).unwrap();
    assert_eq!(rv["$schema"], "https://opencode.ai/config.json");
    assert_eq!(rv["model"], "anthropic/claude-sonnet-4-5");
    assert_eq!(rv["mcp"]["other"]["url"], "https://mcp.example.com");
    assert!(rv["mcp"].get("xcloom").is_none());
    assert_eq!(
        edit_json_with_spec(
            Some(&removed),
            Op::Uninstall,
            CMD,
            "opencode.json",
            OPENCODE_SPEC
        )
        .unwrap(),
        Edit::NotPresent
    );
}

#[test]
fn toml_install_into_file_without_trailing_newline() {
    let Edit::Write { text, .. } =
        edit_codex_toml(Some("model = \"o3\""), Op::Install, CMD, "f").unwrap()
    else {
        panic!("expected a write");
    };
    assert_eq!(text, format!("model = \"o3\"\n\n{}", codex_block(CMD)));
}

#[test]
fn jsonc_comments_and_trailing_commas_are_read_and_reported() {
    // Zed's default settings.json starts with `//` comments; VS Code and Cursor allow
    // trailing commas and `/* */` blocks.
    let src = "// Zed settings\n{\n  /* theme */ \"theme\": \"One // Dark\",\n  \"context_servers\": {\n    \"other\": { \"command\": \"o\", },\n  },\n}\n";
    let Edit::Write {
        text,
        status,
        drops_comments,
    } = edit_json_with_spec(Some(src), Op::Install, CMD, "f", ZED_SPEC).unwrap()
    else {
        panic!("expected a write");
    };
    assert_eq!(status, "updated");
    assert!(drops_comments);
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        v["theme"], "One // Dark",
        "`//` inside a string is not a comment"
    );
    assert_eq!(v["context_servers"]["other"]["command"], "o");
    assert_eq!(v["context_servers"]["xcloom"]["command"], CMD);
    assert!(text.find("\"theme\"").unwrap() < text.find("\"context_servers\"").unwrap());

    // Already registered: nothing to write, so the comments stay.
    let registered = format!(
        "// keep\n{{\n  \"context_servers\": {{ \"xcloom\": {{ \"command\": {}, \"args\": [\"mcp\"], }}, }},\n}}\n",
        serde_json::to_string(CMD).unwrap()
    );
    assert_eq!(
        edit_json_with_spec(Some(&registered), Op::Install, CMD, "f", ZED_SPEC).unwrap(),
        Edit::Unchanged
    );

    // Trailing commas alone lose nothing, so no comment note.
    let Edit::Write { drops_comments, .. } = edit_json(
        Some("{\"mcpServers\": {\"a\": {\"command\": \"x\"},},}"),
        Op::Install,
        CMD,
        "f",
    )
    .unwrap() else {
        panic!("expected a write");
    };
    assert!(!drops_comments);
}

#[test]
fn jsonc_to_json_keeps_line_numbers_and_string_escapes() {
    let (strict, had) =
        jsonc_to_json("{\n// a\n\"k\": \"a\\\"//b\", /* x\ny */ \"n\": [1,],\n}").unwrap();
    assert!(had);
    assert_eq!(strict.matches('\n').count(), 4);
    let v: Value = serde_json::from_str(&strict).unwrap();
    assert_eq!(v["k"], "a\"//b");
    assert_eq!(v["n"], json!([1]));
    let err = jsonc_to_json("{\n\n /* never closed").unwrap_err();
    assert!(err.contains("line 3"), "{err}");
}

fn request<'a>(repo: &'a Path, home: &'a Path) -> ConfigRequest<'a> {
    ConfigRequest {
        op: Op::Install,
        repo,
        claude: false,
        cursor: false,
        codex: false,
        opencode: false,
        zed: false,
        vscode: false,
        antigravity: false,
        windsurf: false,
        all: true,
        global: false,
        repo_local_only: false,
        home_override: Some(home),
        dry_run: true,
        json: true,
    }
}

#[test]
fn all_includes_antigravity_globally_except_for_init() {
    let td = tempfile::tempdir().unwrap();
    let (repo, home) = (td.path().join("repo"), td.path().join("home"));
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&home).unwrap();

    let targets = resolve_targets(&request(&repo, &home)).unwrap();
    let agy: Vec<_> = targets
        .iter()
        .filter(|t| t.client == Client::Antigravity)
        .collect();
    assert_eq!(agy.len(), 1);
    assert!(agy[0].global);
    assert!(agy[0].path().ends_with(".gemini/config/mcp_config.json"));
    assert!(targets
        .iter()
        .filter(|t| t.client != Client::Antigravity)
        .all(|t| !t.global && t.path().starts_with(fs::canonicalize(&repo).unwrap())));

    let init_like = ConfigRequest {
        repo_local_only: true,
        ..request(&repo, &home)
    };
    assert!(resolve_targets(&init_like)
        .unwrap()
        .iter()
        .all(|t| t.client != Client::Antigravity && !t.global));
}

#[test]
fn repo_targets_get_bare_name_and_global_targets_get_the_absolute_path() {
    let cmds = ServerCommands {
        global: "/opt/homebrew/bin/xcloom".into(),
        path_entry: None,
        on_path: false,
        exe: Some(PathBuf::from(
            "/opt/homebrew/Cellar/xcloom/0.10.0/bin/xcloom",
        )),
    };
    let target = |global| Target {
        client: Client::Claude,
        base: PathBuf::from("/r"),
        segs: vec![".mcp.json".into()],
        new_mode: 0o644,
        global,
    };
    assert_eq!(cmds.for_target(&target(false)), "xcloom");
    assert_eq!(cmds.for_target(&target(true)), "/opt/homebrew/bin/xcloom");

    let warnings = command_warnings(&cmds, &[target(false)]);
    assert_eq!(warnings.len(), 1);
    assert!(
        warnings[0].contains("not on PATH")
            && warnings[0].contains("/opt/homebrew/Cellar/xcloom/0.10.0/bin"),
        "{warnings:?}"
    );
    assert!(command_warnings(&cmds, &[target(true)]).is_empty());
    let on_path = ServerCommands {
        on_path: true,
        ..cmds
    };
    assert!(command_warnings(&on_path, &[target(false)]).is_empty());
}

/// `mcp install --dry-run` printed `would creat`, `would updat`, `would remov`.
#[test]
fn dry_run_lines_use_whole_verbs() {
    assert_eq!(super::dry_run_verb("created"), "create");
    assert_eq!(super::dry_run_verb("updated"), "update");
    assert_eq!(super::dry_run_verb("removed"), "remove");
}
