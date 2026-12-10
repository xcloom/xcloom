//! CLI DX tests covering:
//! 1. Expanded MCP client installer (Zed, VS Code, Antigravity, Windsurf, `--all`)
//! 2. Unified one-shot `xcloom init` (`.xcloom.json`, git merge drivers, local skills, MCP, doctor)
//! 3. `xcloom doctor` exit codes on critical failures vs non-fatal warnings and `--strict`
//! 4. Local macOS Keychain automatic signing fallback and `.dev` suffix actionable UX

use crate::devux::keychain_sign::{
    resolve_dev_physical_signing_with_identities, DevPhysicalSigning,
};
use crate::devux::DevOptions;
use crate::doctor_cli::{
    collect_doctor_report, evaluate_doctor_health, inspect_repo_config_health,
    probe_macos_compilers_in, run_doctor_with_options,
};
use crate::init_cli::{run_init_with_extras, InitHookArgs, InitOptions};
use crate::mcp_server::install::{apply as apply_mcp, ConfigRequest as McpReq, Op as McpOp};
use crate::preview_cli::{resolve_preview_signing_with_overrides, PreviewSigningBackend};
use crate::Cli;
use clap::Parser;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use xcloom_core::config::XCLoomRepoConfig;
use xcloom_sign::der_cms::{
    build_self_signed_x509_cert_with_ou_der, extract_x509_cert_details, CodeSignPrivateKey,
};
use xcloom_sign::{
    enrich_identities_with_public_certs, format_dev_suffix_profile_mismatch_error,
    format_keychain_fallback_notice, LocalKeychainIdentity, ProvisioningProfileMeta,
};

fn mk_xcodeproj(repo: &Path, name: &str) {
    let proj = repo.join(format!("{name}.xcodeproj"));
    fs::create_dir_all(proj.join("xcshareddata/xcschemes")).unwrap();
    fs::write(
        proj.join("project.pbxproj"),
        format!(
            "AA = {{ isa = PBXNativeTarget; name = {name}; productType = \"com.apple.product-type.application\"; }};\n"
        ),
    )
    .unwrap();
    fs::write(
        proj.join(format!("xcshareddata/xcschemes/{name}.xcscheme")),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Scheme version=\"1.7\"></Scheme>\n",
    )
    .unwrap();
}

fn mk_dev_profile(
    team_id: &str,
    app_id_pattern: &str,
    udids: &[&str],
    certs_der: &[&[u8]],
) -> Vec<u8> {
    let mut ent = plist::Dictionary::new();
    ent.insert(
        "application-identifier".into(),
        plist::Value::String(app_id_pattern.into()),
    );
    ent.insert("get-task-allow".into(), plist::Value::Boolean(true));
    let mut root = plist::Dictionary::new();
    root.insert(
        "UUID".into(),
        plist::Value::String(format!("UUID-{team_id}-{app_id_pattern}")),
    );
    root.insert(
        "Name".into(),
        plist::Value::String(format!("Dev {app_id_pattern}")),
    );
    root.insert(
        "TeamIdentifier".into(),
        plist::Value::Array(vec![plist::Value::String(team_id.into())]),
    );
    root.insert(
        "ApplicationIdentifierPrefix".into(),
        plist::Value::Array(vec![plist::Value::String(team_id.into())]),
    );
    root.insert(
        "ProvisionedDevices".into(),
        plist::Value::Array(
            udids
                .iter()
                .map(|u| plist::Value::String((*u).into()))
                .collect(),
        ),
    );
    root.insert(
        "DeveloperCertificates".into(),
        plist::Value::Array(
            certs_der
                .iter()
                .map(|c| plist::Value::Data(c.to_vec()))
                .collect(),
        ),
    );
    root.insert("Entitlements".into(), plist::Value::Dictionary(ent));
    let mut xml = Vec::new();
    plist::Value::Dictionary(root)
        .to_writer_xml(&mut xml)
        .unwrap();

    xcloom_test_support::cms_signed_data(&xml)
}

fn mk_cached_team_store(cache_root: &Path, team_id: &str, bundle_id: &str) {
    let key = CodeSignPrivateKey::generate_p256();
    let cert = build_self_signed_x509_cert_with_ou_der(
        &key,
        1,
        &format!("Apple Development: {team_id} ({team_id})"),
        team_id,
        "US",
        -3600,
        86_400 * 60,
    )
    .unwrap();
    let prof = mk_dev_profile(
        team_id,
        &format!("{team_id}.{bundle_id}"),
        &["UDID-1"],
        &[&cert],
    );
    let tdir = cache_root.join(team_id);
    fs::create_dir_all(&tdir).unwrap();
    fs::write(tdir.join("c1.cer"), &cert).unwrap();
    fs::write(tdir.join("c1.key.pem"), key.to_pkcs8_pem().unwrap()).unwrap();
    let p12 = xcloom_sign::der_cms::export_pkcs12_bundle(
        &key,
        std::slice::from_ref(&cert),
        "xcloom",
        "c1",
    )
    .unwrap();
    fs::write(tdir.join("c1.p12"), &p12).unwrap();
    fs::write(tdir.join("c1.p12.pass"), "xcloom\n").unwrap();
    fs::write(tdir.join("p1.mobileprovision"), &prof).unwrap();

    let details = extract_x509_cert_details(&cert).unwrap();
    let mut manifest = xcloom_asc::TeamProvisionManifest::new(team_id, None);
    manifest.certs.push(xcloom_asc::CachedCertEntry {
        id: "c1".into(),
        sha256_fingerprint: details.sha256_hex,
        sha1_fingerprint: details.sha1_hex,
        serial_hex: details.serial_hex,
        common_name: details.common_name,
        team_id: team_id.into(),
        not_after_unix: details.not_after_unix,
        spki_sha256: details.spki_sha256_hex,
        cert_type: "IOS_DEVELOPMENT".into(),
        source: xcloom_asc::CertSource::KeychainImported,
        has_wwdr_chain: false,
        cert_file: "c1.cer".into(),
        key_file: "c1.key.pem".into(),
        p12_file: "c1.p12".into(),
        p12_password_file: Some("c1.p12.pass".into()),
    });
    let pm = ProvisioningProfileMeta::from_bytes(prof).unwrap();
    manifest.profiles.insert(
        format!("development:{bundle_id}"),
        xcloom_asc::CachedProfileEntry {
            id: pm.uuid.clone(),
            uuid: pm.uuid.clone(),
            team_id: pm.team_id.clone(),
            app_id_prefix: pm.app_id_prefix.clone(),
            bundle_id_pattern: pm.bundle_id_pattern.clone(),
            profile_channel: pm.profile_channel,
            expiration_unix: pm.expiration_unix,
            cert_sha256s: pm.cert_sha256s.clone(),
            devices_hash: pm.devices_hash_sha256(),
            profile_file: "p1.mobileprovision".into(),
        },
    );
    xcloom_asc::save_team_manifest_locked(cache_root, &manifest).unwrap();
}

// ---------------------------------------------------------------------------
// 1. Expanded MCP Client Support (Zed, VS Code, Antigravity, Windsurf, --all)
// ---------------------------------------------------------------------------

#[test]
fn wave6_dx_mcp_install_supports_zed_vscode_antigravity_windsurf_and_all() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("app");
    // `--all` writes Antigravity's user-level file, so every call uses a fake home.
    let home = td.path().join("home");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(repo.join(".zed")).unwrap();
    fs::create_dir_all(repo.join(".vscode")).unwrap();

    // Pre-populate Zed settings.json and VS Code mcp.json to verify preservation + backup.
    let zed_cfg = repo.join(".zed/settings.json");
    let zed_orig = "{\n  \"theme\": \"One Dark\",\n  \"context_servers\": {\n    \"other\": {\n      \"command\": \"echo\",\n      \"args\": []\n    }\n  }\n}\n";
    fs::write(&zed_cfg, zed_orig).unwrap();

    let vscode_cfg = repo.join(".vscode/mcp.json");
    let vscode_orig = "{\n  \"servers\": {\n    \"existing\": {\n      \"type\": \"stdio\",\n      \"command\": \"node\",\n      \"args\": [\"srv.js\"]\n    }\n  }\n}\n";
    fs::write(&vscode_cfg, vscode_orig).unwrap();

    // Default with no client flags MUST still edit ONLY Claude `.mcp.json` (backward compat).
    let def_rep = apply_mcp(&McpReq {
        op: McpOp::Install,
        repo: &repo,
        claude: false,
        cursor: false,
        codex: false,
        opencode: false,
        zed: false,
        vscode: false,
        antigravity: false,
        windsurf: false,
        all: false,
        global: false,
        repo_local_only: false,
        home_override: Some(&home),
        dry_run: false,
        json: true,
    })
    .unwrap();
    assert_eq!(def_rep["installed"].as_array().unwrap().len(), 1);
    assert_eq!(def_rep["installed"][0]["client"], "claude");
    assert!(repo.join(".mcp.json").is_file());
    assert!(!repo.join(".antigravity/mcp.json").exists());
    assert!(!repo.join("opencode.json").exists());

    // `--all` configures all 8 clients cleanly.
    let all_rep = apply_mcp(&McpReq {
        op: McpOp::Install,
        repo: &repo,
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
        home_override: Some(&home),
        dry_run: false,
        json: true,
    })
    .unwrap();
    let clients: Vec<&str> = all_rep["installed"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["client"].as_str())
        .collect();
    assert_eq!(
        clients,
        vec![
            "claude",
            "cursor",
            "codex",
            "zed",
            "vscode",
            "antigravity",
            "windsurf",
            "opencode"
        ]
    );

    // Zed preserves existing keys, writes backup, uses `context_servers`.
    let zed_after = fs::read_to_string(&zed_cfg).unwrap();
    let zed_json: Value = serde_json::from_str(&zed_after).unwrap();
    assert_eq!(zed_json["theme"], "One Dark");
    assert_eq!(zed_json["context_servers"]["other"]["command"], "echo");
    assert_eq!(
        zed_json["context_servers"]["xcloom"]["args"],
        json!(["mcp"])
    );
    assert!(zed_after.find("\"theme\"").unwrap() < zed_after.find("\"context_servers\"").unwrap());
    let zed_backups: Vec<_> = fs::read_dir(repo.join(".zed"))
        .unwrap()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("settings.json.xcloom-backup-")
        })
        .collect();
    assert_eq!(zed_backups.len(), 1);

    // VS Code uses `servers` + `"type": "stdio"`, preserves `existing`.
    let vscode_json: Value =
        serde_json::from_str(&fs::read_to_string(&vscode_cfg).unwrap()).unwrap();
    assert_eq!(vscode_json["servers"]["existing"]["command"], "node");
    assert_eq!(vscode_json["servers"]["xcloom"]["type"], "stdio");
    assert_eq!(vscode_json["servers"]["xcloom"]["args"], json!(["mcp"]));

    // Antigravity reads only its user-level file, so `--all` writes that one (never an unused
    // repo-local `.antigravity/mcp.json`); Windsurf uses `mcpServers`.
    assert!(
        !repo.join(".antigravity/mcp.json").exists(),
        "repo-local --all must not create dead .antigravity/mcp.json"
    );
    let agy_entry = all_rep["installed"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["client"] == "antigravity")
        .expect("antigravity entry");
    assert_eq!(agy_entry["status"], "created");
    assert!(home.join(".gemini/config/mcp_config.json").is_file());
    let ws_json: Value =
        serde_json::from_str(&fs::read_to_string(repo.join(".windsurf/mcp.json")).unwrap())
            .unwrap();
    assert_eq!(ws_json["mcpServers"]["xcloom"]["args"], json!(["mcp"]));

    // OpenCode uses `$schema` + `"mcp"` with `"type": "local"`, array `command`, and `"enabled": true`.
    let oc_json: Value =
        serde_json::from_str(&fs::read_to_string(repo.join("opencode.json")).unwrap()).unwrap();
    assert_eq!(oc_json["$schema"], "https://opencode.ai/config.json");
    assert_eq!(oc_json["mcp"]["xcloom"]["type"], "local");
    assert_eq!(oc_json["mcp"]["xcloom"]["enabled"], json!(true));
    assert_eq!(
        oc_json["mcp"]["xcloom"]["command"]
            .as_array()
            .and_then(|a| a.get(1))
            .and_then(Value::as_str),
        Some("mcp")
    );

    // Second `--all` install is 100% idempotent (`unchanged`, no second backup).
    let all_again = apply_mcp(&McpReq {
        op: McpOp::Install,
        repo: &repo,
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
        home_override: Some(&home),
        dry_run: false,
        json: true,
    })
    .unwrap();
    assert!(all_again["installed"]
        .as_array()
        .unwrap()
        .iter()
        .all(|item| item["status"] == "unchanged"));

    // `--all` uninstall removes only `xcloom` from every client and leaves existing entries intact.
    let un_rep = apply_mcp(&McpReq {
        op: McpOp::Uninstall,
        repo: &repo,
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
        home_override: Some(&home),
        dry_run: false,
        json: true,
    })
    .unwrap();
    assert!(un_rep["uninstalled"]
        .as_array()
        .unwrap()
        .iter()
        .all(|item| item["status"] == "removed"));
    let zed_removed: Value = serde_json::from_str(&fs::read_to_string(&zed_cfg).unwrap()).unwrap();
    assert!(zed_removed["context_servers"].get("xcloom").is_none());
    assert_eq!(zed_removed["context_servers"]["other"]["command"], "echo");
    let vs_removed: Value =
        serde_json::from_str(&fs::read_to_string(&vscode_cfg).unwrap()).unwrap();
    assert!(vs_removed["servers"].get("xcloom").is_none());
    assert_eq!(vs_removed["servers"]["existing"]["command"], "node");
    let oc_removed: Value =
        serde_json::from_str(&fs::read_to_string(repo.join("opencode.json")).unwrap()).unwrap();
    assert_eq!(oc_removed["$schema"], "https://opencode.ai/config.json");
    assert!(oc_removed["mcp"].get("xcloom").is_none());
}

#[test]
fn wave6_dx_mcp_cli_flags_parse_all_new_clients_and_reject_bad_json_without_mutating() {
    for argv in [
        &[
            "xcloom",
            "mcp",
            "install",
            "--opencode",
            "--zed",
            "--vscode",
            "--antigravity",
            "--windsurf",
        ][..],
        &["xcloom", "mcp", "install", "--all", "--dry-run", "--json"][..],
        &["xcloom", "mcp", "uninstall", "--all", "--global"][..],
    ] {
        Cli::try_parse_from(argv).unwrap_or_else(|e| panic!("failed to parse {argv:?}: {e}"));
    }

    // Invalid Zed settings.json must fail cleanly without modifying the file. (Comments are
    // JSONC and accepted; a missing comma is not.)
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("bad_zed");
    fs::create_dir_all(repo.join(".zed")).unwrap();
    let bad = "{ // comment\n \"theme\": \"x\" \"context_servers\": {} }\n";
    let zed_cfg = repo.join(".zed/settings.json");
    fs::write(&zed_cfg, bad).unwrap();
    let err = apply_mcp(&McpReq {
        op: McpOp::Install,
        repo: &repo,
        claude: false,
        cursor: false,
        codex: false,
        opencode: false,
        zed: true,
        vscode: false,
        antigravity: false,
        windsurf: false,
        all: false,
        global: false,
        repo_local_only: false,
        home_override: None,
        dry_run: false,
        json: false,
    })
    .map(|rep| crate::mcp_server::install::report_error(&rep).expect("zed must fail"))
    .unwrap()
    .to_string();
    assert!(err.contains("context_servers"), "{err}");
    assert_eq!(fs::read_to_string(&zed_cfg).unwrap(), bad);
}

#[cfg(unix)]
#[test]
fn wave6_dx_mcp_install_rejects_symlinks_for_new_clients() {
    let td = tempfile::tempdir().unwrap();
    let secret = td.path().join("secret.json");
    fs::write(&secret, "{\"keep\":true}\n").unwrap();
    let fake_home = td.path().join("fake_home");
    fs::create_dir_all(&fake_home).unwrap();

    for (dir_name, file_name, opencode, zed, vscode, agy, ws, repo_local_only) in [
        (
            ".zed",
            "settings.json",
            false,
            true,
            false,
            false,
            false,
            false,
        ),
        (
            ".vscode", "mcp.json", false, false, true, false, false, false,
        ),
        (
            ".windsurf",
            "mcp.json",
            false,
            false,
            false,
            false,
            true,
            false,
        ),
        ("", "opencode.json", true, false, false, false, false, false),
    ] {
        let slug = if dir_name.is_empty() {
            "opencode"
        } else {
            dir_name.trim_start_matches('.')
        };
        let repo = td.path().join(format!("repo_{slug}"));
        let parent = if dir_name.is_empty() {
            repo.clone()
        } else {
            repo.join(dir_name)
        };
        fs::create_dir_all(&parent).unwrap();
        std::os::unix::fs::symlink(&secret, parent.join(file_name)).unwrap();
        let res = apply_mcp(&McpReq {
            op: McpOp::Install,
            repo: &repo,
            claude: false,
            cursor: false,
            codex: false,
            opencode,
            zed,
            vscode,
            antigravity: agy,
            windsurf: ws,
            all: false,
            global: false,
            repo_local_only,
            home_override: Some(&fake_home),
            dry_run: false,
            json: false,
        });
        assert!(
            res.unwrap()["errors"]
                .as_array()
                .is_some_and(|e| e.len() == 1),
            "symlink target must be rejected for {slug}"
        );
        assert_eq!(fs::read_to_string(&secret).unwrap(), "{\"keep\":true}\n");
    }

    // Global Antigravity (auto-redirected without `--global`) and global OpenCode must also reject symlinks
    // inside `fake_home` without ever touching real `$HOME`.
    let agy_repo = td.path().join("repo_agy_global");
    fs::create_dir_all(&agy_repo).unwrap();
    fs::create_dir_all(fake_home.join(".gemini/config")).unwrap();
    std::os::unix::fs::symlink(&secret, fake_home.join(".gemini/config/mcp_config.json")).unwrap();
    let agy_err = apply_mcp(&McpReq {
        op: McpOp::Install,
        repo: &agy_repo,
        claude: false,
        cursor: false,
        codex: false,
        opencode: false,
        zed: false,
        vscode: false,
        antigravity: true,
        windsurf: false,
        all: false,
        global: false,
        repo_local_only: false,
        home_override: Some(&fake_home),
        dry_run: false,
        json: false,
    });
    assert!(
        crate::mcp_server::install::report_error(&agy_err.unwrap()).is_some(),
        "symlinked global Antigravity config must be rejected"
    );
    assert_eq!(fs::read_to_string(&secret).unwrap(), "{\"keep\":true}\n");

    fs::create_dir_all(fake_home.join(".config/opencode")).unwrap();
    std::os::unix::fs::symlink(&secret, fake_home.join(".config/opencode/opencode.json")).unwrap();
    let oc_err = apply_mcp(&McpReq {
        op: McpOp::Install,
        repo: &agy_repo,
        claude: false,
        cursor: false,
        codex: false,
        opencode: true,
        zed: false,
        vscode: false,
        antigravity: false,
        windsurf: false,
        all: false,
        global: true,
        repo_local_only: false,
        home_override: Some(&fake_home),
        dry_run: false,
        json: false,
    });
    assert!(
        crate::mcp_server::install::report_error(&oc_err.unwrap()).is_some(),
        "symlinked global OpenCode config must be rejected"
    );
    assert_eq!(fs::read_to_string(&secret).unwrap(), "{\"keep\":true}\n");
}

// ---------------------------------------------------------------------------
// 2. Unified One-Shot `xcloom init`
// ---------------------------------------------------------------------------

#[test]
fn wave6_dx_init_one_shot_sets_up_git_repo_editors_skills_mcp_and_supports_dry_run_and_skip_flags()
{
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("OneShotApp");
    mk_xcodeproj(&repo, "OneShotApp");
    assert!(Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["-c", "core.fsync=none", "init", "-q"])
        .status()
        .unwrap()
        .success());
    let _ = fs::remove_dir_all(repo.join(".git/hooks"));
    // Pre-create editor directories so one-shot init auto-detects them inside the repo.
    fs::create_dir_all(repo.join(".cursor")).unwrap();
    fs::create_dir_all(repo.join(".zed")).unwrap();
    fs::create_dir_all(repo.join(".vscode")).unwrap();

    let base_opts = InitOptions {
        github_actions: false,
        force: false,
        lsp: false,
        merge_drivers: false,
        scheme: None,
        no_generate: true,
        json: false,
    };

    // 1. `--dry-run` writes ZERO files.
    run_init_with_extras(
        &repo,
        &base_opts,
        &InitHookArgs {
            dry_run: true,
            skip_doctor: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!repo.join(".xcloom.json").exists());
    assert!(!repo.join(".gitattributes").exists());
    assert!(!repo.join(".mcp.json").exists());
    assert!(!repo.join(".zed/settings.json").exists());
    assert!(!repo.join(".vscode/mcp.json").exists());
    assert!(!repo.join(".agents/skills").exists());

    // 2. Real one-shot `xcloom init` configures everything in one pass (skills copied into the
    // repository with `--repo-skills`; merge rules kept in the clone's own attributes file).
    run_init_with_extras(
        &repo,
        &base_opts,
        &InitHookArgs {
            repo_skills: true,
            skip_doctor: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(repo.join(".xcloom.json").is_file());
    assert!(!repo.join(".gitattributes").exists());
    let attrs = fs::read_to_string(repo.join(".git/info/attributes")).unwrap();
    assert!(attrs.contains("*.pbxproj merge=xcloom-pbxproj"));
    assert!(attrs.contains("*.xcstrings merge=xcloom-xcstrings"));
    assert!(repo.join(".mcp.json").is_file());
    assert!(repo.join(".cursor/mcp.json").is_file());
    assert!(repo.join(".zed/settings.json").is_file());
    assert!(repo.join(".vscode/mcp.json").is_file());
    assert!(!repo.join(".windsurf/mcp.json").exists());
    assert!(repo.join(".cursor/skills/xcloom/SKILL.md").is_file());

    // 3. Opt-out flags (`--skip-mcp --skip-skill --skip-doctor --skip-merge-drivers`) and non-git repo.
    let non_git = td.path().join("PlainNonGit");
    mk_xcodeproj(&non_git, "PlainNonGit");
    run_init_with_extras(
        &non_git,
        &base_opts,
        &InitHookArgs {
            skip_mcp: true,
            skip_skill: true,
            skip_doctor: true,
            skip_merge_drivers: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(non_git.join(".xcloom.json").is_file());
    assert!(!non_git.join(".gitattributes").exists());
    assert!(!non_git.join(".mcp.json").exists());
    assert!(!non_git.join(".agents/skills").exists());

    // 4. Invalid `--mcp-clients` fails cleanly BEFORE writing `.xcloom.json`.
    let bad_clients = td.path().join("BadClients");
    mk_xcodeproj(&bad_clients, "BadClients");
    let err = run_init_with_extras(
        &bad_clients,
        &base_opts,
        &InitHookArgs {
            mcp_clients: Some("claude,not-an-editor".into()),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(crate::output::error_code(&err), "invalid_mcp_client");
    assert!(!bad_clients.join(".xcloom.json").exists());

    // 5. CLI flag parsing for all new init flags.
    Cli::try_parse_from([
        "xcloom",
        "init",
        "--dry-run",
        "--skip-mcp",
        "--skip-skill",
        "--skip-doctor",
        "--skip-merge-drivers",
        "--mcp-clients",
        "claude,zed,vscode",
        "--claude-hook",
        "--github-actions",
        "--json",
    ])
    .expect("new init flags must parse");
}

// ---------------------------------------------------------------------------
// 3. `xcloom doctor` Exit Codes, Corrupt Config, Stripped Toolchain & --strict
// ---------------------------------------------------------------------------

#[test]
fn wave6_dx_doctor_exit_logic_distinguishes_optional_warnings_from_critical_failures() {
    // 1. Healthy macOS report with ONLY optional warnings (missing Metal Toolchain, missing axe)
    //    -> `ok: true` by default, `ok: false` under `--strict`.
    let warn_only_report = json!({
        "os": "macos",
        "host_tools_ready": true,
        "host_tools": [
            {"name": "git", "available": true, "required_for": "git"},
            {"name": "xcrun", "available": true, "required_for": "xcrun"},
            {"name": "xcodebuild", "available": true, "required_for": "xcodebuild"},
            {"name": "codesign", "available": true, "required_for": "codesign"}
        ],
        "toolchain_compilers": [
            {"name": "swiftc", "available": true, "required_for": "swift"},
            {"name": "clang", "available": true, "required_for": "clang"}
        ],
        "xcode_build": "27B100",
        "developer_dir_error": Value::Null,
        "config_valid": Value::Null,
        "metal_toolchain_installed": false,
        "embedded_cas_ready": true,
        "sim_axe_installed": false,
        "asc_api_key_ready": false,
        "remote_cluster_configured": false
    });
    let default_eval = evaluate_doctor_health(&warn_only_report, false);
    assert!(
        default_eval.ok,
        "optional warnings must NOT fail default doctor: {default_eval:?}"
    );
    assert_eq!(default_eval.status, "warn");
    assert!(default_eval.failures.is_empty());
    assert!(!default_eval.warnings.is_empty());

    let strict_eval = evaluate_doctor_health(&warn_only_report, true);
    assert!(
        !strict_eval.ok,
        "--strict must fail when warnings are present: {strict_eval:?}"
    );

    // 2. Missing required host tool (`xcrun`) or compiler (`swiftc`) -> CRITICAL FAIL (`ok: false`).
    let missing_toolchain_report = json!({
        "os": "macos",
        "host_tools_ready": false,
        "host_tools": [
            {"name": "git", "available": true, "required_for": "git"},
            {"name": "xcrun", "available": false, "required_for": "xcrun", "remediation": "install Xcode"}
        ],
        "toolchain_compilers": [
            {"name": "swiftc", "available": false, "required_for": "swift", "remediation": "install Xcode"},
            {"name": "clang", "available": true, "required_for": "clang"}
        ],
        "xcode_build": "",
        "developer_dir_error": "DEVELOPER_DIR '/nonexistent' does not exist or is not a directory",
        "config_valid": Value::Null
    });
    let fail_eval = evaluate_doctor_health(&missing_toolchain_report, false);
    assert!(!fail_eval.ok);
    assert_eq!(fail_eval.status, "fail");
    assert!(
        fail_eval
            .failures
            .iter()
            .any(|f| f.check == "host_tool:xcrun"),
        "{fail_eval:?}"
    );
    assert!(
        fail_eval
            .failures
            .iter()
            .any(|f| f.check == "compiler:swiftc"),
        "{fail_eval:?}"
    );
    assert!(
        fail_eval
            .failures
            .iter()
            .any(|f| f.check == "developer_dir"),
        "{fail_eval:?}"
    );

    // 3. Stripped PATH compiler probe finds neither swiftc nor clang.
    let empty_compilers = probe_macos_compilers_in("", "/nonexistent/Developer");
    assert_eq!(empty_compilers.len(), 2);
    assert!(empty_compilers.iter().all(|c| !c.available));

    // 4. Corrupt `.xcloom.json` triggers a real `doctor_failed` error from `run_doctor_with_options`.
    let td = tempfile::tempdir().unwrap();
    let broken_repo = td.path().join("CorruptCfgApp");
    mk_xcodeproj(&broken_repo, "CorruptCfgApp");
    fs::write(broken_repo.join(".xcloom.json"), "{ invalid json !!!").unwrap();

    let health = inspect_repo_config_health(&broken_repo);
    assert_eq!(health.valid, Some(false));
    assert!(health
        .error
        .as_deref()
        .is_some_and(|m| m.contains("not valid JSON")));

    let rep = collect_doctor_report(Some(&broken_repo), None, None, None, None);
    assert_eq!(rep["config_valid"], json!(false));
    let health = evaluate_doctor_health(&rep, false);
    assert!(!health.ok);
    assert!(health.failures.iter().any(|f| f.check == "repo_config"));

    let run_err = run_doctor_with_options(Some(&broken_repo), false, false).unwrap_err();
    assert_eq!(crate::output::error_code(&run_err), "doctor_failed");

    // 5. CLI `--strict` flag parses cleanly.
    Cli::try_parse_from(["xcloom", "doctor", "--strict", "--json"])
        .expect("doctor --strict must parse");
}

// ---------------------------------------------------------------------------
// 4. Local macOS Keychain Automatic Signing Fallback & `.dev` Suffix UX
// ---------------------------------------------------------------------------

#[test]
fn wave6_dx_preview_and_dev_keychain_fallback_order_and_dev_suffix_message() {
    let td = tempfile::tempdir().unwrap();
    let cache = td.path().join("provisioning");
    let xcode_profiles = td.path().join("xcode_profiles");
    fs::create_dir_all(&xcode_profiles).unwrap();

    // Generate a mock local Apple Development identity (simulating macOS Keychain).
    let key = CodeSignPrivateKey::generate_p256();
    let cert = build_self_signed_x509_cert_with_ou_der(
        &key,
        1,
        "Apple Development: Jane Doe (TEAMKC0001)",
        "TEAMKC0001",
        "US",
        -3600,
        86_400 * 60,
    )
    .unwrap();
    let details = extract_x509_cert_details(&cert).unwrap();
    let mut kc_ids = vec![LocalKeychainIdentity {
        sha1_hex: details.sha1_hex.to_ascii_uppercase(),
        common_name: details.common_name.clone(),
        team_id: None,
        cert_sha256_hex: None,
        cert_der: None,
    }];
    enrich_identities_with_public_certs(&mut kc_ids, std::slice::from_ref(&cert));

    // Write a profile covering ONLY the base bundle ID `com.example.App` (not `.dev`).
    let base_prof = mk_dev_profile(
        "TEAMKC0001",
        "TEAMKC0001.com.example.App",
        &["UDID-PHONE-1"],
        &[&cert],
    );
    fs::write(xcode_profiles.join("base.mobileprovision"), &base_prof).unwrap();

    // 1. Preview requesting `com.example.App.dev` when only `com.example.App` profile exists ->
    //    crisp 1-line message naming both instant fixes.
    let mut team = String::new();
    let mut prof = None;
    let mut warns = Vec::new();
    let suffix_err = resolve_preview_signing_with_overrides(
        Some(&cache),
        "com.example.App.dev",
        "com.example.App",
        None,
        &mut team,
        &mut prof,
        &mut warns,
        true,
        Some(&kc_ids),
        Some(std::slice::from_ref(&xcode_profiles)),
    )
    .err()
    .expect("missing .dev profile with base profile present must return actionable message");
    assert_eq!(
        format!("{suffix_err:#}"),
        format_dev_suffix_profile_mismatch_error("com.example.App.dev", "com.example.App")
    );
    assert_eq!(
        format!("{suffix_err:#}"),
        "No provisioning profile matches 'com.example.App.dev' (found one for 'com.example.App'). Pass --bundle-id-suffix \"\" to reuse your existing profile, or run 'xcloom provision --bundle-id com.example.App.dev --profile-type ios-app-development'."
    );

    // 2. Passing `--bundle-id-suffix ""` (requesting `com.example.App`) resolves via local Keychain
    //    fallback seamlessly and logs 1 calm notice mentioning `xcloom sign import-keychain`!
    let mut team2 = String::new();
    let mut prof2 = None;
    let mut warns2 = Vec::new();
    let resolved = resolve_preview_signing_with_overrides(
        Some(&cache),
        "com.example.App",
        "com.example.App",
        Some("UDID-PHONE-1"),
        &mut team2,
        &mut prof2,
        &mut warns2,
        true,
        Some(&kc_ids),
        Some(std::slice::from_ref(&xcode_profiles)),
    )
    .expect("local Keychain fallback must match base bundle ID + UDID");
    assert!(matches!(resolved, PreviewSigningBackend::MacOsKeychain(_)));
    assert_eq!(team2, "TEAMKC0001");
    assert_eq!(prof2, Some(xcode_profiles.join("base.mobileprovision")));
    assert!(
        warns2
            .iter()
            .any(|w| w.contains("xcloom sign import-keychain --team-id TEAMKC0001")),
        "notice must mention import-keychain: {warns2:?}"
    );
    assert!(!format_keychain_fallback_notice(&kc_ids[0], "TEAMKC0001").contains('!'));
    assert!(!format_keychain_fallback_notice(&kc_ids[0], "TEAMKC0001").contains('—'));

    // 3. Cached `.p12` in `~/.cache/xcloom/provisioning` ALWAYS wins over Keychain fallback!
    mk_cached_team_store(&cache, "TEAMCACH01", "com.example.App.dev");
    let mut team3 = String::new();
    let mut prof3 = None;
    let mut warns3 = Vec::new();
    let cached = resolve_preview_signing_with_overrides(
        Some(&cache),
        "com.example.App.dev",
        "com.example.App",
        Some("UDID-1"),
        &mut team3,
        &mut prof3,
        &mut warns3,
        true,
        Some(&kc_ids),
        Some(std::slice::from_ref(&xcode_profiles)),
    )
    .expect("cached credentials must be preferred");
    assert!(matches!(cached, PreviewSigningBackend::Pure(_)));
    assert_eq!(team3, "TEAMCACH01");

    // 4. `xcloom dev --device physical` prefers cache first, then falls back to Keychain identity.
    let dev_opts = DevOptions {
        repo: PathBuf::from("."),
        scheme: String::new(),
        configuration: String::new(),
        device: "physical".into(),
        watch: false,
        canvas: false,
        port: 0,
        hot_port: 8790,
        runner_host: "127.0.0.1".into(),
        runner_port: 8100,
        relay_url: None,
        room_id: None,
        room_token: None,
        pair_secret: None,
        no_wait_ack: false,
        ack_timeout_secs: 20,
        cloudflare: false,
        team_id: String::new(),
        p12: None,
        p12_password_env: "XCLOOM_P12_PASSWORD".into(),
        cert: None,
        key: None,
        chain: None,
        max_events: None,
        skip_initial_build: true,
        json: true,
    };
    let empty_cache = td.path().join("empty_cache");
    fs::create_dir_all(&empty_cache).unwrap();
    let dev_kc = resolve_dev_physical_signing_with_identities(
        &dev_opts,
        &XCLoomRepoConfig::default(),
        Some(&empty_cache),
        Some(&kc_ids),
    )
    .expect("dev physical signing must fall back to Keychain identity when cache is empty");
    match dev_kc {
        DevPhysicalSigning::MacOsKeychain { team_id, identity } => {
            assert_eq!(team_id, "TEAMKC0001");
            assert_eq!(identity.sha1_hex, kc_ids[0].sha1_hex);
        }
        DevPhysicalSigning::Pure(_, _) => panic!("expected MacOsKeychain fallback"),
    }

    let dev_cached = resolve_dev_physical_signing_with_identities(
        &dev_opts,
        &XCLoomRepoConfig::default(),
        Some(&cache),
        Some(&kc_ids),
    )
    .expect("dev physical signing must prefer cached credentials when present");
    assert!(matches!(dev_cached, DevPhysicalSigning::Pure(ref t, _) if t == "TEAMCACH01"));
}

#[test]
fn wave6_dx_preview_cached_cert_with_base_profile_only_returns_dev_suffix_message() {
    let td = tempfile::tempdir().unwrap();
    let cache = td.path().join("provisioning");
    // Cached cert + profile ONLY for unsuffixed `com.example.App`.
    mk_cached_team_store(&cache, "TEAMBASE01", "com.example.App");

    let mut team = "TEAMBASE01".to_string();
    let mut prof = None;
    let mut warns = Vec::new();
    let err = resolve_preview_signing_with_overrides(
        Some(&cache),
        "com.example.App.dev",
        "com.example.App",
        None,
        &mut team,
        &mut prof,
        &mut warns,
        true,
        None,
        Some(std::slice::from_ref(&cache)),
    )
    .err()
    .expect("missing .dev profile with cached base profile must suggest --bundle-id-suffix \"\"");
    assert_eq!(
        format!("{err:#}"),
        "No provisioning profile matches 'com.example.App.dev' (found one for 'com.example.App'). Pass --bundle-id-suffix \"\" to reuse your existing profile, or run 'xcloom provision --bundle-id com.example.App.dev --profile-type ios-app-development'."
    );
}

#[test]
fn gate_a_doctor_strict_passes_when_native_sim_bridge_ready_and_orphan_remediation_is_valid() {
    // 1. Healthy macOS host with native CoreSimulator bridge ready and no third-party `axe`:
    //    0 warnings -> `--strict` MUST pass (`ok: true`, `status: "ok"`).
    let healthy_native = json!({
        "os": "macos",
        "host_tools_ready": true,
        "host_tools": [
            {"name": "git", "available": true, "required_for": "git"},
            {"name": "xcrun", "available": true, "required_for": "xcrun"},
            {"name": "xcodebuild", "available": true, "required_for": "xcodebuild"},
            {"name": "codesign", "available": true, "required_for": "codesign"}
        ],
        "toolchain_compilers": [
            {"name": "swiftc", "available": true, "required_for": "swift"},
            {"name": "clang", "available": true, "required_for": "clang"}
        ],
        "xcode_build": "27B100",
        "developer_dir_error": Value::Null,
        "config_valid": Value::Null,
        "metal_toolchain_installed": true,
        "embedded_cas_ready": true,
        "sim_bridge_ready": true,
        "sim_axe_installed": false
    });
    let strict_eval = evaluate_doctor_health(&healthy_native, true);
    assert!(
        strict_eval.ok,
        "healthy macOS host with native CoreSimulator bridge ready must pass --strict without axe: {strict_eval:?}"
    );
    assert_eq!(strict_eval.status, "ok");
    assert!(strict_eval.warnings.is_empty(), "{strict_eval:?}");

    // 2. Orphaned simulator remediation must recommend `xcloom sim lease --reap-once`, never `sim cleanup`.
    let orphan_report = json!({
        "os": "macos",
        "host_tools_ready": true,
        "host_tools": [],
        "toolchain_compilers": [],
        "xcode_build": "27B100",
        "metal_toolchain_installed": true,
        "embedded_cas_ready": true,
        "sim_bridge_ready": true,
        "sim_axe_installed": false,
        "simulator_fleet": {
            "orphan_xcloom_count": 2
        }
    });
    let orphan_eval = evaluate_doctor_health(&orphan_report, false);
    let sim_warn = orphan_eval
        .warnings
        .iter()
        .find(|w| w.check == "simulator_fleet")
        .expect("expected simulator_fleet warning");
    let rem = sim_warn.remediation.as_deref().unwrap_or("");
    assert!(rem.contains("xcloom sim lease --reap-once"), "{rem}");
    assert!(!rem.contains("sim cleanup"), "{rem}");
}

#[test]
fn gate_a_antigravity_cli_flags_notes_telemetry_help_and_incremental_init() {
    use clap::CommandFactory;

    // 1. Telemetry `--help` accurately describes opt-in (off by default), never stale "opt-out".
    let cmd = Cli::command();
    let telem_about = cmd
        .find_subcommand("telemetry")
        .and_then(|s| s.get_about())
        .map(|s| s.to_string())
        .unwrap_or_default();
    assert!(
        telem_about.contains("opt-in")
            && telem_about.contains("off by default")
            && telem_about.contains("DO_NOT_TRACK=1"),
        "telemetry help must state opt-in + off by default + DO_NOT_TRACK=1: {telem_about}"
    );
    assert!(
        !telem_about.to_ascii_lowercase().contains("opt-out"),
        "stale opt-out phrasing in telemetry help: {telem_about}"
    );

    // 2. `--antigravity`, `--agy`, `--opencode`, and `--all` parse on both `skill install` and `mcp install`,
    //    and `provision` accepts both `--device` and its `--devices` alias.
    for argv in [
        &["xcloom", "skill", "install", "--antigravity"][..],
        &["xcloom", "skill", "install", "--agy"][..],
        &["xcloom", "skill", "install", "--opencode"][..],
        &["xcloom", "skill", "install", "--all"][..],
        &["xcloom", "mcp", "install", "--agy"][..],
        &["xcloom", "mcp", "install", "--antigravity", "--global"][..],
        &["xcloom", "mcp", "install", "--opencode"][..],
        &["xcloom", "mcp", "install", "--opencode", "--global"][..],
        &[
            "xcloom",
            "provision",
            "--bundle-id",
            "com.example.App",
            "--profile-type",
            "ios-app-development",
            "--device",
            "UDID-1:iPhone",
        ][..],
        &[
            "xcloom",
            "provision",
            "--bundle-id",
            "com.example.App",
            "--profile-type",
            "ios-app-development",
            "--devices",
            "UDID-1:iPhone",
        ][..],
    ] {
        Cli::try_parse_from(argv).unwrap_or_else(|e| panic!("failed to parse {argv:?}: {e}"));
    }

    // 3. Explicit `mcp install --antigravity` (even without `--global`) writes `<home>/.gemini/config/mcp_config.json`
    //    plus legacy `<home>/.gemini/antigravity/mcp_config.json` when present (tested against temp `fake_home`).
    let td = tempfile::tempdir().unwrap();
    let fake_home = td.path().join("fake_home");
    fs::create_dir_all(fake_home.join(".gemini/antigravity")).unwrap();
    let mcp_repo = td.path().join("AgyMcp");
    fs::create_dir_all(&mcp_repo).unwrap();
    let agy_rep = apply_mcp(&McpReq {
        op: McpOp::Install,
        repo: &mcp_repo,
        claude: false,
        cursor: false,
        codex: false,
        opencode: false,
        zed: false,
        vscode: false,
        antigravity: true,
        windsurf: false,
        all: false,
        global: false,
        repo_local_only: false,
        home_override: Some(&fake_home),
        dry_run: false,
        json: true,
    })
    .unwrap();
    let agy_entries = agy_rep["installed"].as_array().unwrap();
    assert_eq!(agy_entries.len(), 2, "{agy_rep}");
    assert!(fake_home.join(".gemini/config/mcp_config.json").is_file());
    assert!(fake_home
        .join(".gemini/antigravity/mcp_config.json")
        .is_file());
    assert!(!mcp_repo.join(".antigravity/mcp.json").exists());
    let agy_note = agy_entries[0]["note"].as_str().unwrap_or("");
    assert_eq!(
        agy_note,
        "Antigravity loads MCP servers globally; wrote ~/.gemini/config/mcp_config.json (global config even without --global)"
    );

    // Repo-local `--all` without `--global` skips writing dead `<repo>/.antigravity/mcp.json` and
    // writes Antigravity's user-level file, the only one it reads.
    let all_repo = td.path().join("AllLocalMcp");
    let clean_home = td.path().join("clean_home");
    fs::create_dir_all(&all_repo).unwrap();
    fs::create_dir_all(&clean_home).unwrap();
    let all_local = apply_mcp(&McpReq {
        op: McpOp::Install,
        repo: &all_repo,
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
        home_override: Some(&clean_home),
        dry_run: false,
        json: true,
    })
    .unwrap();
    assert!(!all_repo.join(".antigravity/mcp.json").exists());
    assert!(clean_home.join(".gemini/config/mcp_config.json").is_file());
    let agy_all_entry = all_local["installed"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["client"] == "antigravity")
        .expect("antigravity entry");
    assert_eq!(agy_all_entry["status"], "created");
    assert_eq!(agy_all_entry["changed"], json!(true));
    let agy_all_note = agy_all_entry["note"].as_str().unwrap_or("");
    assert!(
        agy_all_note.contains("~/.gemini/config/mcp_config.json"),
        "expected Antigravity note, got: {agy_all_note:?}"
    );

    // 4. `xcloom init --mcp-clients all --repo-skills` installs skills for Claude,
    //    Antigravity/Codex (.agents), Cursor, and OpenCode in the repository; re-running with
    //    `--github-actions` / `--claude-hook` preserves `.xcloom.json`.
    let repo = td.path().join("IncrementalApp");
    mk_xcodeproj(&repo, "IncrementalApp");
    let base_opts = InitOptions {
        github_actions: false,
        force: false,
        lsp: false,
        merge_drivers: false,
        scheme: None,
        no_generate: true,
        json: false,
    };
    run_init_with_extras(
        &repo,
        &base_opts,
        &InitHookArgs {
            mcp_clients: Some("all".into()),
            repo_skills: true,
            skip_merge_drivers: true,
            skip_doctor: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(repo.join(".claude/skills/xcloom/SKILL.md").is_file());
    assert!(repo.join(".agents/skills/xcloom/SKILL.md").is_file());
    assert!(repo.join(".cursor/skills/xcloom/SKILL.md").is_file());
    assert!(repo.join(".opencode/skills/xcloom/SKILL.md").is_file());
    assert!(
        !repo.join(".antigravity/mcp.json").exists(),
        "xcloom init must never write unused repo-local .antigravity/mcp.json"
    );
    assert!(repo.join("opencode.json").is_file());

    // Host-level `~/.claude` or `claude` on PATH auto-enables `.claude/skills` in fresh repos.
    let fresh_repo = td.path().join("FreshClaudeRepo");
    let claude_home = td.path().join("claude_home");
    let bin_dir = td.path().join("claude_bin");
    fs::create_dir_all(&fresh_repo).unwrap();
    fs::create_dir_all(claude_home.join(".claude")).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();
    let claude_bin = bin_dir.join("claude");
    fs::write(&claude_bin, "#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&claude_bin, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let by_home = crate::init_cli::planned_skill_targets_with(
        &fresh_repo,
        false,
        &[],
        false,
        Some(&claude_home),
        None,
    );
    assert!(
        by_home.claude,
        "expected ~/.claude to enable .claude/skills"
    );
    let by_path = crate::init_cli::planned_skill_targets_with(
        &fresh_repo,
        false,
        &[],
        false,
        None,
        Some(bin_dir.as_os_str()),
    );
    assert!(
        by_path.claude,
        "expected `claude` on PATH to enable .claude/skills"
    );

    // Hand-edit `.xcloom.json` and confirm incremental `--github-actions --claude-hook` preserves it.
    let cfg_path = repo.join(".xcloom.json");
    let mut cfg_val: Value = serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
    cfg_val["custom_marker"] = json!("keep-me");
    let custom_cfg = serde_json::to_string_pretty(&cfg_val).unwrap() + "\n";
    fs::write(&cfg_path, &custom_cfg).unwrap();

    run_init_with_extras(
        &repo,
        &InitOptions {
            github_actions: true,
            ..base_opts
        },
        &InitHookArgs {
            claude_hook: true,
            skip_merge_drivers: true,
            skip_mcp: true,
            skip_skill: true,
            skip_doctor: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        fs::read_to_string(&cfg_path).unwrap(),
        custom_cfg,
        "incremental init must preserve existing .xcloom.json"
    );
    assert!(repo.join(".github/workflows/xcloom.yml").is_file());
    assert!(repo.join(".claude/settings.local.json").is_file());
    assert!(!repo.join(".claude/settings.json").exists());
}

#[test]
fn gate_a_opencode_mcp_global_preserve_backup_and_init_autodetect() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("OpenCodeApp");
    let fake_home = td.path().join("home");
    mk_xcodeproj(&repo, "OpenCodeApp");
    fs::create_dir_all(&fake_home).unwrap();

    // 1. Pre-populate `<repo>/opencode.json` with a custom `$schema` and another MCP server.
    let oc_cfg = repo.join("opencode.json");
    fs::write(
        &oc_cfg,
        "{\n  \"$schema\": \"https://custom.example/opencode.json\",\n  \"model\": \"openai/gpt-5\",\n  \"mcp\": {\n    \"github\": {\n      \"type\": \"remote\",\n      \"url\": \"https://mcp.github.example\"\n    }\n  }\n}\n",
    )
    .unwrap();

    // `xcloom init` auto-detects OpenCode from `opencode.json`, updates `opencode.json` in place,
    // writes a backup, and with `--repo-skills` installs `.opencode/skills/`.
    let base_opts = InitOptions {
        github_actions: false,
        force: false,
        lsp: false,
        merge_drivers: false,
        scheme: None,
        no_generate: true,
        json: false,
    };
    run_init_with_extras(
        &repo,
        &base_opts,
        &InitHookArgs {
            repo_skills: true,
            skip_merge_drivers: true,
            skip_doctor: true,
            ..Default::default()
        },
    )
    .unwrap();
    let after: Value = serde_json::from_str(&fs::read_to_string(&oc_cfg).unwrap()).unwrap();
    assert_eq!(after["$schema"], "https://custom.example/opencode.json");
    assert_eq!(after["model"], "openai/gpt-5");
    assert_eq!(after["mcp"]["github"]["url"], "https://mcp.github.example");
    assert_eq!(after["mcp"]["xcloom"]["type"], "local");
    assert_eq!(after["mcp"]["xcloom"]["enabled"], json!(true));
    assert!(repo.join(".opencode/skills/xcloom/SKILL.md").is_file());
    let backups: Vec<_> = fs::read_dir(&repo)
        .unwrap()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("opencode.json.xcloom-backup-")
        })
        .collect();
    assert_eq!(backups.len(), 1);

    // 2. Global `--opencode --global` writes `<fake_home>/.config/opencode/opencode.json` with `$schema`,
    //    is idempotent, and uninstalls cleanly leaving `$schema` intact.
    let g_inst = apply_mcp(&McpReq {
        op: McpOp::Install,
        repo: &repo,
        claude: false,
        cursor: false,
        codex: false,
        opencode: true,
        zed: false,
        vscode: false,
        antigravity: false,
        windsurf: false,
        all: false,
        global: true,
        repo_local_only: false,
        home_override: Some(&fake_home),
        dry_run: false,
        json: true,
    })
    .unwrap();
    assert_eq!(g_inst["installed"][0]["status"], "created");
    let global_oc = fake_home.join(".config/opencode/opencode.json");
    assert!(global_oc.is_file());
    let gv: Value = serde_json::from_str(&fs::read_to_string(&global_oc).unwrap()).unwrap();
    assert_eq!(gv["$schema"], "https://opencode.ai/config.json");
    assert_eq!(gv["mcp"]["xcloom"]["type"], "local");
    assert_eq!(gv["mcp"]["xcloom"]["enabled"], json!(true));

    let g_again = apply_mcp(&McpReq {
        op: McpOp::Install,
        repo: &repo,
        claude: false,
        cursor: false,
        codex: false,
        opencode: true,
        zed: false,
        vscode: false,
        antigravity: false,
        windsurf: false,
        all: false,
        global: true,
        repo_local_only: false,
        home_override: Some(&fake_home),
        dry_run: false,
        json: true,
    })
    .unwrap();
    assert_eq!(g_again["installed"][0]["status"], "unchanged");

    let g_un = apply_mcp(&McpReq {
        op: McpOp::Uninstall,
        repo: &repo,
        claude: false,
        cursor: false,
        codex: false,
        opencode: true,
        zed: false,
        vscode: false,
        antigravity: false,
        windsurf: false,
        all: false,
        global: true,
        repo_local_only: false,
        home_override: Some(&fake_home),
        dry_run: false,
        json: true,
    })
    .unwrap();
    assert_eq!(g_un["uninstalled"][0]["status"], "removed");
    let gv_after: Value = serde_json::from_str(&fs::read_to_string(&global_oc).unwrap()).unwrap();
    assert_eq!(gv_after["$schema"], "https://opencode.ai/config.json");
    assert!(gv_after["mcp"].get("xcloom").is_none());
}

#[test]
fn init_mcp_clients_all_configures_every_client_even_when_one_file_is_broken() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("BrokenCursorApp");
    mk_xcodeproj(&repo, "BrokenCursorApp");
    fs::create_dir_all(repo.join(".cursor")).unwrap();
    fs::write(repo.join(".cursor/mcp.json"), "{ not json").unwrap();
    // JSONC (VS Code style) is read, not refused.
    fs::create_dir_all(repo.join(".vscode")).unwrap();
    fs::write(
        repo.join(".vscode/mcp.json"),
        "{\n  // team servers\n  \"servers\": {},\n}\n",
    )
    .unwrap();

    let err = run_init_with_extras(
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
        &InitHookArgs {
            mcp_clients: Some("all".into()),
            skip_merge_drivers: true,
            skip_doctor: true,
            skip_skill: true,
            ..Default::default()
        },
    )
    .expect_err("a client the user asked for failed, so init must fail");
    assert!(format!("{err:#}").contains("cursor"), "{err:#}");
    assert_eq!(
        fs::read_to_string(repo.join(".cursor/mcp.json")).unwrap(),
        "{ not json"
    );
    for file in [
        ".mcp.json",
        ".vscode/mcp.json",
        ".zed/settings.json",
        ".windsurf/mcp.json",
        "opencode.json",
    ] {
        let v: Value = serde_json::from_str(&fs::read_to_string(repo.join(file)).unwrap())
            .unwrap_or_else(|e| panic!("{file}: {e}"));
        let text = v.to_string();
        assert!(text.contains("\"xcloom\""), "{file}: {text}");
        assert!(
            !text.contains(&*td.path().to_string_lossy()),
            "repo files must not hold absolute paths: {file}: {text}"
        );
    }
    assert!(fs::read_to_string(repo.join(".codex/config.toml"))
        .unwrap()
        .contains("command = \"xcloom\""));
}
