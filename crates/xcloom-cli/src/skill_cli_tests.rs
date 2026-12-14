use super::*;

fn copy_bundled_skills_to_temp(root: &Path) {
    for spec in BUNDLED_SKILLS {
        install_bundled_skill_to_dir(spec, &root.join("skills").join(spec.name)).unwrap();
    }
}

#[test]
fn skill_check_validates_both_disk_and_embedded_bundles() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root");
    let cli_subs = crate::cli_subcommands_list();
    let mcp_names = crate::mcp_tool_names_list();

    for rep in [
        check_skill_spec(Some(repo_root), &cli_subs, &mcp_names).unwrap(),
        check_skill_spec(None, &cli_subs, &mcp_names).unwrap(),
    ] {
        assert!(rep.ok, "expected ok report, errors: {:?}", rep.errors);
        assert_eq!(rep.skills.len(), 4);
        assert_eq!(rep.skills[0].skill_name, "xcloom");
        assert_eq!(rep.skills[0].reference_links.len(), 5);
        assert_eq!(rep.skills[1].skill_name, "xcloom-appstore-review");
        assert!(rep.skills[1].frontmatter_valid);
        assert!(rep.skills[1].skill_md_lines <= MAX_COMPANION_SKILL_MD_LINES);
        assert_eq!(rep.skills[1].reference_links.len(), 5);
        assert_eq!(rep.skills[2].skill_name, "xcloom-ui-qa");
        assert!(rep.skills[2].frontmatter_valid);
        assert!(rep.skills[2].skill_md_lines <= MAX_COMPANION_SKILL_MD_LINES);
        assert_eq!(rep.skills[2].reference_links.len(), 2);
        assert_eq!(rep.skills[3].skill_name, "xcloom-binary-audit");
        assert!(rep.skills[3].frontmatter_valid);
        assert!(rep.skills[3].skill_md_lines <= MAX_COMPANION_SKILL_MD_LINES);
        assert_eq!(rep.skills[3].reference_links.len(), 2);
    }
}

#[test]
fn skill_frontmatter_description_is_limited_to_1024_characters() {
    let md = |desc: &str| format!("---\nname: xcloom\ndescription: \"{desc}\"\n---\n\nbody\n");
    let (ok, _, _, errs) = parse_skill_frontmatter(&md(&"é".repeat(MAX_SKILL_DESCRIPTION_CHARS)));
    assert!(ok, "{errs:?}");
    let (ok, _, _, errs) =
        parse_skill_frontmatter(&md(&"a".repeat(MAX_SKILL_DESCRIPTION_CHARS + 1)));
    assert!(!ok);
    assert!(errs[0].contains("1025 characters"), "{errs:?}");
    // All bundled skills fit.
    for spec in BUNDLED_SKILLS {
        let (ok, _, _, errs) = parse_skill_frontmatter_for(spec.skill_md, spec.name);
        assert!(ok, "{}: {errs:?}", spec.name);
    }
}

#[test]
fn skill_check_rejects_appstore_review_frontmatter_size_and_link_violations() {
    let cli_subs = crate::cli_subcommands_list();
    let mcp_names = crate::mcp_tool_names_list();

    // 1. Wrong frontmatter name + over 160 lines + broken link + unlinked ref
    let td = tempfile::tempdir().unwrap();
    copy_bundled_skills_to_temp(td.path());
    let review_dir = td.path().join("skills/xcloom-appstore-review");
    let mut bad_md = String::from(
        "---\nname: wrong-name\ndescription: \"desc\"\n---\n\n[broken](references/missing.md)\n",
    );
    for i in 0..165 {
        bad_md.push_str(&format!("line {i}\n"));
    }
    fs::write(review_dir.join("SKILL.md"), bad_md).unwrap();

    let rep = check_skill_spec(Some(td.path()), &cli_subs, &mcp_names).unwrap();
    assert!(!rep.ok);
    assert!(rep
        .errors
        .iter()
        .any(|e| e.contains("[xcloom-appstore-review]") && e.contains("exceeds <= 160")));
    assert!(rep
        .errors
        .iter()
        .any(|e| e.contains("must be 'xcloom-appstore-review'")));
    assert!(rep
        .errors
        .iter()
        .any(|e| e.contains("broken reference link 'references/missing.md'")));
    assert!(rep
        .errors
        .iter()
        .any(|e| e.contains("unlinked reference file 'references/1-safety.md'")));

    // 2. Nested directory under references/ must fail 1-level-deep validation
    let td2 = tempfile::tempdir().unwrap();
    copy_bundled_skills_to_temp(td2.path());
    let nested = td2
        .path()
        .join("skills/xcloom-appstore-review/references/sub");
    fs::create_dir_all(&nested).unwrap();
    fs::write(nested.join("extra.md"), "# nested\n").unwrap();
    let rep2 = check_skill_spec(Some(td2.path()), &cli_subs, &mcp_names).unwrap();
    assert!(!rep2.ok);
    assert!(rep2
        .errors
        .iter()
        .any(|e| e.contains("nested directory inside references/")));
}

#[test]
fn skill_install_dual_default_only_filters_and_explicit_dir_compat() {
    let td = tempfile::tempdir().unwrap();
    let proj = td.path().join("proj");
    fs::create_dir_all(&proj).unwrap();

    // Default install writes both sibling skills under each requested harness dir
    let res = execute_skill_install_with_options(&SkillInstallOptions {
        repo: &proj,
        claude: true,
        codex: true,
        cursor: true,
        agy: true,
        opencode: true,
        agents: true,
        global: false,
        explicit_dir: None,
        only: SkillInstallSelection::All,
    })
    .unwrap();
    assert_eq!(res["ok"].as_bool(), Some(true));
    assert_eq!(res["only"].as_str(), Some("all"));
    for rel in [
        ".claude/skills/xcloom/SKILL.md",
        ".claude/skills/xcloom-appstore-review/SKILL.md",
        ".claude/skills/xcloom-appstore-review/references/5-legal.md",
        ".claude/skills/xcloom-ui-qa/SKILL.md",
        ".claude/skills/xcloom-ui-qa/references/matrix-and-diff-ui.md",
        ".claude/skills/xcloom-binary-audit/SKILL.md",
        ".claude/skills/xcloom-binary-audit/references/xray-dead-code-and-assets.md",
        ".agents/skills/xcloom/SKILL.md",
        ".agents/skills/xcloom-appstore-review/SKILL.md",
        ".agents/skills/xcloom-ui-qa/SKILL.md",
        ".agents/skills/xcloom-binary-audit/SKILL.md",
        ".cursor/skills/xcloom/SKILL.md",
        ".cursor/skills/xcloom-appstore-review/SKILL.md",
        ".cursor/skills/xcloom-ui-qa/SKILL.md",
        ".cursor/skills/xcloom-binary-audit/SKILL.md",
        ".opencode/skills/xcloom/SKILL.md",
        ".opencode/skills/xcloom-appstore-review/SKILL.md",
        ".opencode/skills/xcloom-ui-qa/SKILL.md",
        ".opencode/skills/xcloom-binary-audit/SKILL.md",
    ] {
        assert!(proj.join(rel).is_file(), "missing {rel}");
    }
    assert!(
        !proj.join(".gemini/skills").exists(),
        "Antigravity workspace installs into .agents/skills, not .gemini/skills"
    );

    // Global OpenCode install uses `<home>/.config/opencode/skills/<name>/SKILL.md` and
    // `collect_skill_status_with_home` reports both `project:opencode` and `global:opencode`.
    let fake_home = td.path().join("fake-home");
    fs::create_dir_all(&fake_home).unwrap();
    let global_oc = execute_skill_install_with_home(
        &SkillInstallOptions {
            repo: &proj,
            claude: false,
            codex: false,
            cursor: false,
            agy: false,
            opencode: true,
            agents: false,
            global: true,
            explicit_dir: None,
            only: SkillInstallSelection::All,
        },
        &fake_home,
    )
    .unwrap();
    assert_eq!(global_oc["ok"].as_bool(), Some(true));
    assert!(fake_home
        .join(".config/opencode/skills/xcloom/SKILL.md")
        .is_file());
    assert!(fake_home
        .join(".config/opencode/skills/xcloom-appstore-review/SKILL.md")
        .is_file());
    let oc_stat = collect_skill_status_with_home(Some(&proj), &fake_home);
    let dests = oc_stat["destinations"].as_array().expect("destinations");
    assert!(dests
        .iter()
        .any(|d| d["scope"] == "project:opencode" && d["installed"] == json!(true)));
    assert!(dests
        .iter()
        .any(|d| d["scope"] == "global:opencode" && d["installed"] == json!(true)));

    // `--only appstore-review` installs only that companion skill
    let proj_only = td.path().join("proj-only");
    fs::create_dir_all(&proj_only).unwrap();
    let res_only = execute_skill_install_with_options(&SkillInstallOptions {
        repo: &proj_only,
        claude: true,
        codex: false,
        cursor: false,
        agy: false,
        opencode: false,
        agents: false,
        global: false,
        explicit_dir: None,
        only: SkillInstallSelection::AppstoreReview,
    })
    .unwrap();
    assert_eq!(res_only["only"].as_str(), Some("appstore-review"));
    assert!(!proj_only.join(".claude/skills/xcloom/SKILL.md").exists());
    assert!(!proj_only
        .join(".claude/skills/xcloom-ui-qa/SKILL.md")
        .exists());
    assert!(proj_only
        .join(".claude/skills/xcloom-appstore-review/SKILL.md")
        .is_file());

    // `--only ui-qa` and `--only binary-audit` install only the selected companion skill
    let proj_ui = td.path().join("proj-ui");
    fs::create_dir_all(&proj_ui).unwrap();
    let res_ui = execute_skill_install_with_options(&SkillInstallOptions {
        repo: &proj_ui,
        claude: true,
        codex: false,
        cursor: false,
        agy: false,
        opencode: false,
        agents: false,
        global: false,
        explicit_dir: None,
        only: SkillInstallSelection::UiQa,
    })
    .unwrap();
    assert_eq!(res_ui["only"].as_str(), Some("ui-qa"));
    assert!(!proj_ui.join(".claude/skills/xcloom/SKILL.md").exists());
    assert!(proj_ui
        .join(".claude/skills/xcloom-ui-qa/SKILL.md")
        .is_file());
    assert!(proj_ui
        .join(".claude/skills/xcloom-ui-qa/references/feel-and-ux-session.md")
        .is_file());

    let explicit_bin = td.path().join("explicit-binary-audit");
    let res_bin = execute_skill_install_with_options(&SkillInstallOptions {
        repo: &proj_ui,
        claude: false,
        codex: false,
        cursor: false,
        agy: false,
        opencode: false,
        agents: false,
        global: false,
        explicit_dir: Some(&explicit_bin),
        only: SkillInstallSelection::BinaryAudit,
    })
    .unwrap();
    assert_eq!(res_bin["only"].as_str(), Some("binary-audit"));
    assert!(explicit_bin.join("SKILL.md").is_file());
    assert!(explicit_bin
        .join("references/startup-order-and-diff.md")
        .is_file());

    // `--dir <custom>` preserves exact existing behavior (installs xcloom into <custom>)
    let explicit = td.path().join("explicit-dir");
    let res_dir = execute_skill_install_with_options(&SkillInstallOptions {
        repo: &proj_only,
        claude: false,
        codex: false,
        cursor: false,
        agy: false,
        opencode: false,
        agents: false,
        global: false,
        explicit_dir: Some(&explicit),
        only: SkillInstallSelection::All,
    })
    .unwrap();
    assert_eq!(res_dir["ok"].as_bool(), Some(true));
    assert!(explicit.join("SKILL.md").is_file());
    assert!(explicit
        .join("references/ota-and-cloudflare-tunnel.md")
        .is_file());
    assert!(!explicit.join("references/1-safety.md").exists());
}

#[test]
fn skill_status_and_mcp_install_preserve_compat_and_report_bundled_skills() {
    let td = tempfile::tempdir().unwrap();
    let proj = td.path().join("mcp-proj");
    fs::create_dir_all(&proj).unwrap();

    let mcp_out = run_mcp_skill(
        &json!({"action": "install", "repo_dir": proj, "claude": true, "opencode": true}),
        &crate::cli_subcommands_list(),
        &crate::mcp_tool_names_list(),
    )
    .unwrap();
    let mcp_val: Value = serde_json::from_str(&mcp_out).unwrap();
    assert_eq!(mcp_val["ok"].as_bool(), Some(true));
    assert!(proj.join(".claude/skills/xcloom/SKILL.md").is_file());
    assert!(proj
        .join(".claude/skills/xcloom-appstore-review/SKILL.md")
        .is_file());
    assert!(proj.join(".opencode/skills/xcloom/SKILL.md").is_file());

    let stat = collect_skill_status(Some(&proj));
    assert_eq!(stat["skill_name"].as_str(), Some("xcloom"));
    assert_eq!(stat["embedded_files"].as_array().map(Vec::len), Some(6));
    let bundled = stat["bundled_skills"].as_array().expect("bundled_skills");
    assert_eq!(bundled.len(), 4);
    assert_eq!(bundled[0]["skill_name"].as_str(), Some("xcloom"));
    assert_eq!(
        bundled[1]["skill_name"].as_str(),
        Some("xcloom-appstore-review")
    );
    assert_eq!(
        bundled[1]["embedded_files"].as_array().map(Vec::len),
        Some(6)
    );
    assert_eq!(bundled[2]["skill_name"].as_str(), Some("xcloom-ui-qa"));
    assert_eq!(
        bundled[2]["embedded_files"].as_array().map(Vec::len),
        Some(3)
    );
    assert_eq!(
        bundled[3]["skill_name"].as_str(),
        Some("xcloom-binary-audit")
    );
    assert_eq!(
        bundled[3]["embedded_files"].as_array().map(Vec::len),
        Some(3)
    );
    assert!(parse_skill_frontmatter(EMBEDDED_SKILL_MD).0);
}
