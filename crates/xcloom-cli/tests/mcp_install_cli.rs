//! End-to-end tests for `xcloom mcp install` / `xcloom mcp uninstall`.
//!
//! Every test runs the real binary with a cleared environment and `HOME` pointing at a
//! fresh temporary directory, so no real user configuration, cluster, or App Store
//! Connect credential can be touched.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_xcloom"))
}

struct Sandbox {
    _td: tempfile::TempDir,
    root: PathBuf,
    home: PathBuf,
    repo: PathBuf,
}

fn sandbox() -> Sandbox {
    let td = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(td.path()).unwrap();
    let home = root.join("home");
    let repo = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    Sandbox {
        _td: td,
        root,
        home,
        repo,
    }
}

fn run_with_env(sb: &Sandbox, args: &[&str], path_env: &str, extra: &[(&str, &Path)]) -> Output {
    let mut cmd = Command::new(bin());
    cmd.env_clear()
        .env("HOME", &sb.home)
        .env("PATH", path_env)
        .current_dir(&sb.root)
        .args(args);
    for (k, v) in extra {
        cmd.env(k, v);
    }
    cmd.output().unwrap()
}

fn run(sb: &Sandbox, args: &[&str]) -> Output {
    run_with_env(sb, args, "", &[])
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn backups_of(file: &Path) -> Vec<PathBuf> {
    let name = file.file_name().unwrap().to_string_lossy().into_owned();
    let mut out: Vec<PathBuf> = fs::read_dir(file.parent().unwrap())
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .map(|n| {
                    n.to_string_lossy()
                        .starts_with(&format!("{name}.xcloom-backup-"))
                })
                .unwrap_or(false)
        })
        .collect();
    out.sort();
    out
}

fn json_of(o: &Output) -> serde_json::Value {
    serde_json::from_str(&stdout(o)).unwrap_or_else(|e| {
        panic!(
            "stdout is not JSON ({e}): {}\nstderr: {}",
            stdout(o),
            stderr(o)
        )
    })
}

#[test]
fn mcp_install_refuses_unparseable_config_and_leaves_it_byte_identical() {
    let sb = sandbox();
    let cfg = sb.home.join(".cursor").join("mcp.json");
    fs::create_dir_all(cfg.parent().unwrap()).unwrap();
    let original = "{\n  \"mcpServers\": {\n    \"keep-me\": { \"command\": \"echo\" \"args\": [\"hi\"] }\n  }\n}\n";
    fs::write(&cfg, original).unwrap();

    let o = run(&sb, &["mcp", "install", "--cursor", "--global"]);
    assert!(
        !o.status.success(),
        "install must fail on unparseable JSON; stdout: {}",
        stdout(&o)
    );
    assert_eq!(
        fs::read_to_string(&cfg).unwrap(),
        original,
        "file must stay byte-identical"
    );
    assert!(
        backups_of(&cfg).is_empty(),
        "no backup should be written when nothing is changed"
    );
    let err = stderr(&o);
    assert!(
        err.contains(&cfg.display().to_string()),
        "error must name the file: {err}"
    );
    assert!(
        err.contains("line 3"),
        "error must give the parse position: {err}"
    );
    assert!(
        err.contains("\"xcloom\""),
        "error must include a snippet to paste by hand: {err}"
    );
}

#[test]
fn mcp_install_reads_jsonc_and_backs_up_the_commented_original() {
    let sb = sandbox();
    let cfg = sb.home.join(".config").join("zed").join("settings.json");
    fs::create_dir_all(cfg.parent().unwrap()).unwrap();
    let original = "// Zed settings\n//\n// For information on how to configure Zed, see the Zed\n// documentation: https://zed.dev/docs/configuring-zed\n{\n  \"ui_font_size\": 16,\n  \"buffer_font_size\": 15,\n}\n";
    fs::write(&cfg, original).unwrap();

    let o = run(&sb, &["mcp", "install", "--zed", "--global", "--json"]);
    assert!(o.status.success(), "stderr: {}", stderr(&o));
    let v: serde_json::Value = serde_json::from_str(&fs::read_to_string(&cfg).unwrap()).unwrap();
    assert_eq!(v["ui_font_size"], 16);
    assert_eq!(
        v["context_servers"]["xcloom"]["args"],
        serde_json::json!(["mcp"])
    );
    let backups = backups_of(&cfg);
    assert_eq!(backups.len(), 1);
    assert_eq!(fs::read_to_string(&backups[0]).unwrap(), original);
    let entry = &json_of(&o)["installed"][0];
    assert!(
        entry["note"].as_str().unwrap_or("").contains("comments"),
        "the report must say the comments were not kept: {entry}"
    );
}

#[test]
fn mcp_install_all_global_configures_other_clients_when_one_file_is_broken() {
    let sb = sandbox();
    let broken = sb.home.join(".cursor").join("mcp.json");
    fs::create_dir_all(broken.parent().unwrap()).unwrap();
    fs::write(&broken, "{ not json").unwrap();

    let o = run(&sb, &["mcp", "install", "--all", "--global", "--json"]);
    assert!(!o.status.success(), "a failed client must fail the command");
    assert_eq!(fs::read_to_string(&broken).unwrap(), "{ not json");
    let report = json_of(&o);
    assert_eq!(report["ok"], false);
    let entries = report["installed"].as_array().unwrap();
    let cursor = entries.iter().find(|e| e["client"] == "cursor").unwrap();
    assert_eq!(cursor["status"], "error");
    assert!(cursor["error"].as_str().unwrap().contains("mcp.json"));
    for client in [
        "claude",
        "codex",
        "zed",
        "windsurf",
        "opencode",
        "antigravity",
    ] {
        let e = entries.iter().find(|e| e["client"] == client).unwrap();
        assert_eq!(e["status"], "created", "{client}: {e}");
    }
    assert!(sb.home.join(".claude.json").is_file());
    assert!(sb.home.join(".gemini/config/mcp_config.json").is_file());
}

#[test]
fn mcp_install_rejects_non_object_mcp_servers_without_touching_the_file() {
    let sb = sandbox();
    let cfg = sb.repo.join(".mcp.json");
    let original = "{\"mcpServers\": [\"not-an-object\"], \"other\": true}\n";
    fs::write(&cfg, original).unwrap();
    let o = run(
        &sb,
        &[
            "mcp",
            "install",
            "--claude",
            "--repo",
            sb.repo.to_str().unwrap(),
        ],
    );
    assert!(!o.status.success(), "stdout: {}", stdout(&o));
    assert_eq!(fs::read_to_string(&cfg).unwrap(), original);

    let root_array = sb.repo.join(".cursor").join("mcp.json");
    fs::create_dir_all(root_array.parent().unwrap()).unwrap();
    fs::write(&root_array, "[1, 2]\n").unwrap();
    let o = run(
        &sb,
        &[
            "mcp",
            "install",
            "--cursor",
            "--repo",
            sb.repo.to_str().unwrap(),
        ],
    );
    assert!(!o.status.success());
    assert_eq!(fs::read_to_string(&root_array).unwrap(), "[1, 2]\n");
}

#[cfg(unix)]
#[test]
fn mcp_install_preserves_key_order_backs_up_and_is_idempotent() {
    use std::os::unix::fs::PermissionsExt;
    let sb = sandbox();
    let cfg = sb.home.join(".claude.json");
    let original = "{\n  \"zeta\": 1,\n  \"alpha\": {\n    \"b\": 2,\n    \"a\": \"\\u00e9\"\n  },\n  \"mcpServers\": {\n    \"other\": {\n      \"command\": \"echo\",\n      \"args\": []\n    }\n  },\n  \"price\": 1.50\n}\n";
    fs::write(&cfg, original).unwrap();
    fs::set_permissions(&cfg, fs::Permissions::from_mode(0o600)).unwrap();

    let o = run(&sb, &["mcp", "install", "--claude", "--global", "--json"]);
    assert!(o.status.success(), "stderr: {}", stderr(&o));
    let report = json_of(&o);
    assert_eq!(report["installed"][0]["status"], "updated");

    let after = fs::read_to_string(&cfg).unwrap();
    let pos = |needle: &str| {
        after
            .find(needle)
            .unwrap_or_else(|| panic!("missing {needle} in {after}"))
    };
    assert!(
        pos("\"zeta\"") < pos("\"alpha\""),
        "top-level key order must be kept:\n{after}"
    );
    assert!(
        pos("\"b\"") < pos("\"a\""),
        "nested key order must be kept:\n{after}"
    );
    assert!(
        pos("\"other\"") < pos("\"xcloom\""),
        "new server is appended:\n{after}"
    );
    assert!(
        after.contains("\"a\": \"\\u00e9\""),
        "string escapes kept verbatim:\n{after}"
    );
    assert!(
        after.contains("\"price\": 1.50"),
        "number literal kept verbatim:\n{after}"
    );
    let parsed: serde_json::Value = serde_json::from_str(&after).unwrap();
    assert_eq!(parsed["mcpServers"]["other"]["command"], "echo");
    assert_eq!(
        parsed["mcpServers"]["xcloom"]["args"],
        serde_json::json!(["mcp"])
    );
    assert_eq!(
        fs::metadata(&cfg).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let backups = backups_of(&cfg);
    assert_eq!(backups.len(), 1, "exactly one backup expected: {backups:?}");
    assert_eq!(fs::read_to_string(&backups[0]).unwrap(), original);
    assert_eq!(
        fs::metadata(&backups[0]).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let o2 = run(&sb, &["mcp", "install", "--claude", "--global", "--json"]);
    assert!(o2.status.success(), "stderr: {}", stderr(&o2));
    assert_eq!(json_of(&o2)["installed"][0]["status"], "unchanged");
    assert_eq!(fs::read_to_string(&cfg).unwrap(), after);
    assert_eq!(
        backups_of(&cfg).len(),
        1,
        "an unchanged run must not write another backup"
    );
}

#[test]
fn mcp_install_dry_run_writes_nothing() {
    let sb = sandbox();
    let o = run(
        &sb,
        &[
            "mcp",
            "install",
            "--claude",
            "--cursor",
            "--codex",
            "--repo",
            sb.repo.to_str().unwrap(),
            "--dry-run",
            "--json",
        ],
    );
    assert!(o.status.success(), "stderr: {}", stderr(&o));
    let report = json_of(&o);
    assert_eq!(report["installed"].as_array().unwrap().len(), 3);
    assert_eq!(
        fs::read_dir(&sb.repo).unwrap().count(),
        0,
        "dry run must not create files"
    );
}

#[test]
fn mcp_uninstall_removes_only_the_xcloom_entry() {
    let sb = sandbox();
    let repo = sb.repo.to_str().unwrap();
    let cfg = sb.repo.join(".mcp.json");
    fs::write(
        &cfg,
        "{\"mcpServers\": {\"keep\": {\"command\": \"echo\"}}, \"z\": 0}\n",
    )
    .unwrap();

    assert!(run(&sb, &["mcp", "install", "--claude", "--repo", repo])
        .status
        .success());
    let o = run(
        &sb,
        &["mcp", "uninstall", "--claude", "--repo", repo, "--json"],
    );
    assert!(o.status.success(), "stderr: {}", stderr(&o));
    assert_eq!(json_of(&o)["uninstalled"][0]["status"], "removed");
    let v: serde_json::Value = serde_json::from_str(&fs::read_to_string(&cfg).unwrap()).unwrap();
    assert!(v["mcpServers"].get("xcloom").is_none());
    assert_eq!(v["mcpServers"]["keep"]["command"], "echo");
    assert_eq!(v["z"], 0);

    let again = run(
        &sb,
        &["mcp", "uninstall", "--claude", "--repo", repo, "--json"],
    );
    assert!(again.status.success());
    assert_eq!(json_of(&again)["uninstalled"][0]["status"], "not_present");

    let missing = run(&sb, &["mcp", "uninstall", "--cursor", "--repo", repo]);
    assert!(
        missing.status.success(),
        "missing file is a no-op: {}",
        stderr(&missing)
    );
    assert!(
        stdout(&missing).contains("not registered"),
        "{}",
        stdout(&missing)
    );
    assert!(!sb.repo.join(".cursor").exists());
}

#[test]
fn mcp_install_codex_edits_config_toml_and_round_trips() {
    let sb = sandbox();
    let cfg = sb.home.join(".codex").join("config.toml");
    fs::create_dir_all(cfg.parent().unwrap()).unwrap();
    let original = "# user settings\nmodel = \"o3\"\n\n[mcp_servers.other]\ncommand = \"npx\"\nargs = [\"-y\", \"other\"]\n";
    fs::write(&cfg, original).unwrap();

    let o = run(&sb, &["mcp", "install", "--codex", "--global"]);
    assert!(o.status.success(), "stderr: {}", stderr(&o));
    let after = fs::read_to_string(&cfg).unwrap();
    assert!(
        after.starts_with(original),
        "existing text must be kept verbatim:\n{after}"
    );
    assert!(
        after.contains("[mcp_servers.xcloom]\ncommand = \""),
        "{after}"
    );
    assert!(after.contains("args = [\"mcp\"]"), "{after}");
    assert!(
        !sb.home.join(".codex").join("mcp.json").exists(),
        "Codex does not read mcp.json"
    );

    let o2 = run(&sb, &["mcp", "install", "--codex", "--global", "--json"]);
    assert_eq!(json_of(&o2)["installed"][0]["status"], "unchanged");

    let o3 = run(&sb, &["mcp", "uninstall", "--codex", "--global"]);
    assert!(o3.status.success(), "stderr: {}", stderr(&o3));
    assert_eq!(
        fs::read_to_string(&cfg).unwrap(),
        original,
        "uninstall restores the original text"
    );
}

#[test]
fn mcp_install_codex_updates_existing_table_in_place_and_honours_codex_home() {
    let sb = sandbox();
    let codex_home = sb.root.join("codex-home");
    fs::create_dir_all(&codex_home).unwrap();
    let cfg = codex_home.join("config.toml");
    let original = "[mcp_servers.xcloom]\n# pinned by me\ncommand = \"/old/xcloom\"\nstartup_timeout_sec = 30\n\n[mcp_servers.xcloom.env]\nRUST_LOG = \"info\"\n\n[tui]\nnotifications = true\n";
    fs::write(&cfg, original).unwrap();

    let o = run_with_env(
        &sb,
        &["mcp", "install", "--codex", "--global"],
        "",
        &[("CODEX_HOME", &codex_home)],
    );
    assert!(o.status.success(), "stderr: {}", stderr(&o));
    let after = fs::read_to_string(&cfg).unwrap();
    assert!(!after.contains("/old/xcloom"), "{after}");
    assert!(after.contains("# pinned by me"), "{after}");
    assert!(after.contains("startup_timeout_sec = 30"), "{after}");
    assert!(
        after.contains("[mcp_servers.xcloom.env]\nRUST_LOG = \"info\""),
        "{after}"
    );
    assert!(after.contains("[tui]\nnotifications = true"), "{after}");
    assert!(after.contains("args = [\"mcp\"]"), "{after}");
    assert!(
        !sb.home.join(".codex").exists(),
        "CODEX_HOME must be used instead of ~/.codex"
    );

    let un = run_with_env(
        &sb,
        &["mcp", "uninstall", "--codex", "--global"],
        "",
        &[("CODEX_HOME", &codex_home)],
    );
    assert!(un.status.success(), "stderr: {}", stderr(&un));
    let removed = fs::read_to_string(&cfg).unwrap();
    assert!(!removed.contains("mcp_servers.xcloom"), "{removed}");
    assert!(removed.contains("[tui]\nnotifications = true"), "{removed}");
}

#[test]
fn mcp_install_refuses_invalid_codex_toml() {
    let sb = sandbox();
    let cfg = sb.repo.join(".codex").join("config.toml");
    fs::create_dir_all(cfg.parent().unwrap()).unwrap();
    let original = "model = \"o3\nbroken = [\n";
    fs::write(&cfg, original).unwrap();
    let o = run(
        &sb,
        &[
            "mcp",
            "install",
            "--codex",
            "--repo",
            sb.repo.to_str().unwrap(),
        ],
    );
    assert!(!o.status.success());
    assert_eq!(fs::read_to_string(&cfg).unwrap(), original);
    assert!(
        stderr(&o).contains("[mcp_servers.xcloom]"),
        "{}",
        stderr(&o)
    );
}

#[cfg(unix)]
#[test]
fn mcp_install_writes_bare_name_in_repo_files_and_absolute_path_in_global_files() {
    let sb = sandbox();
    let bindir = sb.root.join("bin");
    fs::create_dir_all(&bindir).unwrap();
    // Homebrew and install.sh put a symlink (or copy) on PATH; the symlink path is written so
    // a `brew upgrade` that moves the real binary keeps the config valid.
    let link = bindir.join("xcloom");
    std::os::unix::fs::symlink(bin(), &link).unwrap();
    let repo = sb.repo.to_str().unwrap();
    let read = |p: &Path| -> serde_json::Value {
        serde_json::from_str(&fs::read_to_string(p).unwrap()).unwrap()
    };

    // 1. Repo files never get an absolute path, even when xcloom is not on PATH, and the
    //    command says how to fix PATH.
    let o = run(
        &sb,
        &["mcp", "install", "--claude", "--repo", repo, "--json"],
    );
    assert!(o.status.success(), "stderr: {}", stderr(&o));
    assert_eq!(
        read(&sb.repo.join(".mcp.json"))["mcpServers"]["xcloom"]["command"],
        "xcloom"
    );
    let report = json_of(&o);
    assert_eq!(report["xcloom_on_path"], false);
    let warning = report["warnings"][0].as_str().unwrap_or("");
    assert!(warning.contains("not on PATH"), "{report}");

    // 2. Global files get the PATH entry when it is this binary.
    let o = run_with_env(
        &sb,
        &["mcp", "install", "--cursor", "--global", "--json"],
        bindir.to_str().unwrap(),
        &[],
    );
    assert!(o.status.success(), "stderr: {}", stderr(&o));
    let cursor = read(&sb.home.join(".cursor/mcp.json"));
    assert_eq!(
        Path::new(cursor["mcpServers"]["xcloom"]["command"].as_str().unwrap()),
        link
    );
    assert_eq!(json_of(&o)["warnings"], serde_json::json!([]));

    // 3. Without xcloom on PATH, global files get this binary's absolute path.
    let o = run(&sb, &["mcp", "install", "--windsurf", "--global"]);
    assert!(o.status.success(), "stderr: {}", stderr(&o));
    let ws = read(&sb.home.join(".codeium/windsurf/mcp_config.json"));
    let cmd = Path::new(ws["mcpServers"]["xcloom"]["command"].as_str().unwrap());
    assert!(cmd.is_absolute(), "{}", cmd.display());
    assert_eq!(
        fs::canonicalize(cmd).unwrap(),
        fs::canonicalize(bin()).unwrap()
    );

    // 4. `--all` without `--global`: repo files bare, Antigravity's global file absolute.
    let o = run_with_env(
        &sb,
        &["mcp", "install", "--all", "--repo", repo, "--json"],
        bindir.to_str().unwrap(),
        &[],
    );
    assert!(o.status.success(), "stderr: {}", stderr(&o));
    assert_eq!(
        read(&sb.repo.join(".cursor/mcp.json"))["mcpServers"]["xcloom"]["command"],
        "xcloom"
    );
    let agy = read(&sb.home.join(".gemini/config/mcp_config.json"));
    assert_eq!(
        Path::new(agy["mcpServers"]["xcloom"]["command"].as_str().unwrap()),
        link
    );
    let report = json_of(&o);
    let entry = report["installed"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["client"] == "antigravity")
        .unwrap()
        .clone();
    assert_eq!(entry["status"], "created", "{entry}");
}
