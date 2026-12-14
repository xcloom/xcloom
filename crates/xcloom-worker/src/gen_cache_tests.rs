use super::*;
use std::cell::Cell;

fn set_mtime(p: &Path, t: std::time::SystemTime) {
    fs::File::options()
        .write(true)
        .open(p)
        .unwrap()
        .set_modified(t)
        .unwrap()
}

#[test]
fn stale_xcodegen_project_warning_tracks_spec_and_includes() {
    let td = tempfile::tempdir().unwrap();
    let records = tempfile::tempdir().unwrap();
    let rec = records.path();
    let root = td.path();
    let warn = |save| stale_xcodegen_warning_in(root, rec, save);
    assert!(warn(true).is_none());
    fs::write(
        root.join("project.yml"),
        "include:\n  - extra.yml\nname: App\n",
    )
    .unwrap();
    fs::write(root.join("extra.yml"), "targets: {}\n").unwrap();
    assert!(warn(true).is_none(), "no generated project yet");
    let pbx_dir = root.join("App.xcodeproj");
    fs::create_dir_all(&pbx_dir).unwrap();
    fs::write(pbx_dir.join("project.pbxproj"), "{}").unwrap();
    let old = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000);
    let new = old + std::time::Duration::from_secs(60);
    set_mtime(&root.join("project.yml"), old);
    set_mtime(&root.join("extra.yml"), old);
    set_mtime(&pbx_dir.join("project.pbxproj"), new);
    assert!(warn(true).is_none());

    fs::write(root.join("extra.yml"), "targets: {App: {}}\n").unwrap();
    set_mtime(
        &root.join("extra.yml"),
        new + std::time::Duration::from_secs(1),
    );
    let w = warn(true).expect("included spec changed");
    assert!(w.starts_with("XCLOOM-XCODEGEN-STALE: extra.yml"), "{w}");
    assert!(w.contains("xcodegen generate"), "{w}");

    // Config-aware warning: when `project_generator` is already configured, never tell the
    // user to configure it again!
    let configured = XCLoomRepoConfig {
        project_generator: "xcodegen generate".into(),
        ..Default::default()
    };
    let for_config = |untrusted, dry| {
        stale_xcodegen_warning_for_config_in(root, Some(&configured), untrusted, dry, rec)
    };
    assert!(
        for_config(false, false).is_none(),
        "normal run with configured project_generator runs it automatically"
    );
    let untrusted_w =
        for_config(true, false).expect("untrusted-pr skips project_generator and warns accurately");
    assert!(untrusted_w.contains("--untrusted-pr"), "{untrusted_w}");
    assert!(
        !untrusted_w.contains("set \"project_generator\""),
        "must not tell user to set already-configured project_generator: {untrusted_w}"
    );
    let dry_w =
        for_config(false, true).expect("dry-run skips project_generator and warns accurately");
    assert!(dry_w.contains("--dry-run"), "{dry_w}");
    assert!(!dry_w.contains("set \"project_generator\""), "{dry_w}");
}

#[test]
fn stale_xcodegen_check_compares_spec_content_not_only_mtime() {
    let td = tempfile::tempdir().unwrap();
    let records = tempfile::tempdir().unwrap();
    let (root, rec) = (td.path(), records.path());
    let spec = root.join("project.yml");
    let pbx_dir = root.join("App.xcodeproj");
    fs::create_dir_all(&pbx_dir).unwrap();
    let pbx = pbx_dir.join("project.pbxproj");
    fs::write(&spec, "name: App\n").unwrap();
    fs::write(&pbx, "{ objects = {}; }").unwrap();
    let t0 = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(2_000_000);
    let ms = std::time::Duration::from_millis;

    // Written by the same checkout a few milliseconds after the project: not stale, and a
    // dry run leaves no record behind.
    set_mtime(&pbx, t0);
    set_mtime(&spec, t0 + ms(8));
    assert!(stale_xcodegen_warning_in(root, rec, false).is_none());
    assert_eq!(fs::read_dir(rec).unwrap().count(), 0);
    assert!(stale_xcodegen_warning_in(root, rec, true).is_none());
    assert_eq!(fs::read_dir(rec).unwrap().count(), 1);

    // Touched later without a content change: still not stale.
    set_mtime(&spec, t0 + ms(60_000));
    assert!(stale_xcodegen_warning_in(root, rec, true).is_none());

    // A real edit is caught by content, even inside the same-write window.
    fs::write(&spec, "name: App\noptions: {}\n").unwrap();
    set_mtime(&spec, t0 + ms(5));
    let w = stale_xcodegen_warning_in(root, rec, true).expect("spec content changed");
    assert!(w.starts_with("XCLOOM-XCODEGEN-STALE: project.yml"), "{w}");

    // Regenerating rewrites the same project bytes after the spec: fresh again.
    set_mtime(&pbx, t0 + ms(70_000));
    assert!(stale_xcodegen_warning_in(root, rec, true).is_none());

    // Without a record, a spec edited well after generation is stale.
    let fresh_records = tempfile::tempdir().unwrap();
    set_mtime(&spec, t0 + ms(140_000));
    assert!(stale_xcodegen_warning_in(root, fresh_records.path(), true).is_some());
}

fn settings_for(cfg: Option<&XCLoomRepoConfig>, mode: &str, comp_env: Option<&str>) -> Vec<String> {
    resolve_xcode_extra_settings_for_job(
        cfg,
        mode,
        "203001020304",
        "",
        comp_env,
        false,
        WorkerRole::CompileOnly,
        &[],
        false,
        "slot1",
    )
    .unwrap()
}

fn has_prefix(settings: &[String], prefix: &str) -> bool {
    settings.iter().any(|s| s.starts_with(prefix))
}

#[test]
fn extra_settings_respect_project_defaults_unless_explicit() {
    let default_cfg = XCLoomRepoConfig::default();
    for mode in ["build", "archive", "testflight"] {
        for cfg in [Some(&default_cfg), None] {
            let s = settings_for(cfg, mode, None);
            for forced in [
                "SWIFT_OPTIMIZATION_LEVEL=",
                "SWIFT_COMPILATION_MODE=",
                "DEBUG_INFORMATION_FORMAT=",
            ] {
                assert!(
                    !has_prefix(&s, forced),
                    "mode={mode} cfg={} must not override `{forced}` by default: {s:?}",
                    cfg.is_some()
                );
            }
            assert!(has_prefix(&s, "CURRENT_PROJECT_VERSION="));
        }
    }
    let s_release = settings_for(Some(&default_cfg), "testflight", None);
    assert!(s_release.contains(&"CURRENT_PROJECT_VERSION=203001020304".to_string()));

    let explicit = XCLoomRepoConfig {
        optimization_level: "-O".into(),
        compilation_mode: "wholemodule".into(),
        ..Default::default()
    };
    let s = settings_for(Some(&explicit), "archive", None);
    assert!(s.contains(&"SWIFT_OPTIMIZATION_LEVEL=-O".to_string()));
    assert!(s.contains(&"SWIFT_COMPILATION_MODE=wholemodule".to_string()));

    // Explicit env override still wins, with or without a repo config.
    let s_env = settings_for(Some(&explicit), "build", Some("singlefile"));
    assert!(s_env.contains(&"SWIFT_COMPILATION_MODE=singlefile".to_string()));
    let s_env_none = settings_for(None, "build", Some("singlefile"));
    assert!(s_env_none.contains(&"SWIFT_COMPILATION_MODE=singlefile".to_string()));
    assert!(!has_prefix(&s_env_none, "SWIFT_OPTIMIZATION_LEVEL="));
    // Empty env override counts as unset.
    assert!(!has_prefix(
        &settings_for(None, "build", Some("")),
        "SWIFT_COMPILATION_MODE="
    ));
}

fn write(p: &Path, body: &str) {
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(p, body).unwrap();
}

/// Fake generator that creates the `.xcodeproj` container and counts invocations.
fn run_counting(src: &Path, runs: &Cell<u32>) -> bool {
    run_or_skip_project_generator_with(src, "xcodegen generate", "", "App.xcodeproj", |cwd, _| {
        runs.set(runs.get() + 1);
        write(&cwd.join("App.xcodeproj/project.pbxproj"), "// generated\n");
        Ok(())
    })
    .unwrap()
}

#[test]
fn gen_stamp_hashes_transitive_xcodegen_include_contents() {
    let td = tempfile::tempdir().unwrap();
    let src = td.path();
    write(
            &src.join("project.yml"),
            "name: App\ninclude:\n  - configs/base.yml\n  - path: configs/targets.yml\n    relativePaths: false\ntargets: {}\n",
        );
    write(
        &src.join("configs/base.yml"),
        "include: [nested/deep.yml]\nsettings:\n  A: 1\n",
    );
    write(
        &src.join("configs/nested/deep.yml"),
        "settings:\n  DEEP: 1\n",
    );
    write(
        &src.join("configs/targets.yml"),
        "targets:\n  App: {type: application}\n",
    );

    let runs = Cell::new(0);
    assert!(run_counting(src, &runs));
    assert!(!run_counting(src, &runs), "unchanged inputs must skip");

    for (rel, body) in [
        (
            "configs/base.yml",
            "include: [nested/deep.yml]\nsettings:\n  A: 2\n",
        ),
        (
            "configs/targets.yml",
            "targets:\n  App: {type: framework}\n",
        ),
        ("configs/nested/deep.yml", "settings:\n  DEEP: 2\n"),
    ] {
        let before = compute_project_generator_stamp(src, "xcodegen generate").unwrap();
        write(&src.join(rel), body);
        let after = compute_project_generator_stamp(src, "xcodegen generate").unwrap();
        assert_ne!(
            before, after,
            "editing included `{rel}` must change the stamp"
        );
        let n = runs.get();
        assert!(
            run_counting(src, &runs),
            "editing included `{rel}` must re-run the generator"
        );
        assert_eq!(runs.get(), n + 1);
    }
}

#[test]
fn gen_stamp_hashes_podfile_and_lockfile_contents() {
    let td = tempfile::tempdir().unwrap();
    let src = td.path();
    write(&src.join("project.yml"), "name: App\n");
    write(
        &src.join("Podfile"),
        "target 'App' do\n  pod 'Alamofire', '5.8.0'\nend\n",
    );
    write(&src.join("Podfile.lock"), "PODS:\n  - Alamofire (5.8.0)\n");

    let runs = Cell::new(0);
    assert!(run_counting(src, &runs));
    assert!(!run_counting(src, &runs));

    write(
        &src.join("Podfile"),
        "target 'App' do\n  pod 'Alamofire', '5.9.0'\nend\n",
    );
    assert!(
        run_counting(src, &runs),
        "editing Podfile must re-run the generator"
    );
    assert!(!run_counting(src, &runs));

    write(&src.join("Podfile.lock"), "PODS:\n  - Alamofire (5.9.0)\n");
    assert!(
        run_counting(src, &runs),
        "editing Podfile.lock must re-run the generator"
    );
    assert_eq!(runs.get(), 3);
}

#[test]
fn gen_stamp_include_paths_stay_confined_to_src_dir() {
    let td = tempfile::tempdir().unwrap();
    let src = td.path().join("repo");
    write(&td.path().join("outside.yml"), "secret: 1\n");
    write(
        &src.join("project.yml"),
        "include:\n  - ../outside.yml\n  - /etc/hosts\n  - path: ${HOME}/x.yml\n",
    );
    let a = compute_project_generator_stamp(&src, "xcodegen generate").unwrap();
    // Content outside the source root is never read into the stamp.
    write(&td.path().join("outside.yml"), "secret: 2\n");
    let b = compute_project_generator_stamp(&src, "xcodegen generate").unwrap();
    assert_eq!(a, b);
}

#[test]
fn parse_xcodegen_includes_covers_list_flow_scalar_and_mapping_forms() {
    let parsed = parse_xcodegen_includes(
            "# top comment\ninclude:\n- a.yml # trailing\n- path: b.yml\n  relativePaths: false\n- {path: c.yml}\nname: X\nsettings:\n  include: not-top-level.yml\n",
        );
    assert_eq!(parsed, vec!["a.yml", "b.yml", "c.yml"]);
    assert_eq!(
        parse_xcodegen_includes("include: [x.yml, \"y.yml\", {path: z.yml}]\n"),
        vec!["x.yml", "y.yml", "z.yml"]
    );
    assert_eq!(
        parse_xcodegen_includes("include: single.yml\n"),
        vec!["single.yml"]
    );
    assert_eq!(
        join_confined_rel("configs", "../shared/s.yml").as_deref(),
        Some("shared/s.yml")
    );
    assert_eq!(join_confined_rel("", "../escape.yml"), None);
    assert_eq!(join_confined_rel("a", "${ROOT}/x.yml"), None);
}

#[test]
fn gen_stamp_hashes_env_values_and_generator_binary_fingerprint() {
    let td = tempfile::tempdir().unwrap();
    let src = td.path().join("repo");
    write(
        &src.join("project.yml"),
        "name: App\nsettings:\n  BUNDLE_ID: ${APP_BUNDLE_ID}\n",
    );
    let bin_dir = td.path().join("bin");
    let make_exec = |p: &Path, body: &str| {
        write(p, body);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
        }
    };
    make_exec(&bin_dir.join("xcodegen"), "#!/bin/sh\necho v1\n");

    let mut env: HashMap<String, String> = HashMap::new();
    env.insert("PATH".into(), bin_dir.to_string_lossy().into_owned());
    env.insert(
        "DEVELOPER_DIR".into(),
        "/Applications/Xcode-27.1.app".into(),
    );
    env.insert("APP_BUNDLE_ID".into(), "com.example.a".into());
    env.insert("UNRELATED_NOISE".into(), "1".into());
    let cmd = "xcodegen generate";
    let stamp = |e: &HashMap<String, String>| {
        compute_project_generator_stamp_with_env(&src, cmd, e).unwrap()
    };
    let base = stamp(&env);

    let mut noise = env.clone();
    noise.insert("UNRELATED_NOISE".into(), "2".into());
    assert_eq!(
        base,
        stamp(&noise),
        "unrelated env must not affect the stamp"
    );

    for (k, v) in [
        ("DEVELOPER_DIR", "/Applications/Xcode-27.2.app"),
        ("APP_BUNDLE_ID", "com.example.b"),
        ("XCODEGEN_TEMPLATE", "x"),
        ("TUIST_CONFIG", "y"),
    ] {
        let mut changed = env.clone();
        changed.insert(k.into(), v.into());
        assert_ne!(
            base,
            stamp(&changed),
            "changing env `{k}` value must change the stamp"
        );
    }

    // Upgrading the generator binary found on PATH (different size) changes the stamp.
    make_exec(&bin_dir.join("xcodegen"), "#!/bin/sh\necho version-two\n");
    let upgraded = stamp(&env);
    assert_ne!(base, upgraded);

    // A generator executable inside the repo is never fingerprinted as a PATH tool.
    make_exec(&src.join("tools/xcodegen"), "#!/bin/sh\n");
    let mut repo_path = env.clone();
    repo_path.insert(
        "PATH".into(),
        src.join("tools").to_string_lossy().into_owned(),
    );
    let mut no_path = env.clone();
    no_path.insert("PATH".into(), String::new());
    assert_eq!(stamp(&repo_path), stamp(&no_path));
}

#[test]
fn gen_cache_lock_serializes_concurrent_project_generator_runs() {
    use std::sync::{
        atomic::{AtomicUsize, Ordering as AOrd},
        Arc, Barrier,
    };

    let td = tempfile::tempdir().unwrap();
    let src = td.path().join("repo");
    write(&src.join("project.yml"), "name: App\n");

    let env = HashMap::new();
    let barrier = Arc::new(Barrier::new(2));
    let active = Arc::new(AtomicUsize::new(0));
    let max_concurrent = Arc::new(AtomicUsize::new(0));
    let run_count = Arc::new(AtomicUsize::new(0));

    let mut handles = Vec::new();
    for _ in 0..2 {
        let s = src.clone();
        let e = env.clone();
        let b = Arc::clone(&barrier);
        let act = Arc::clone(&active);
        let mc = Arc::clone(&max_concurrent);
        let rc = Arc::clone(&run_count);
        handles.push(std::thread::spawn(move || {
            b.wait();
            run_or_skip_project_generator_with_env(
                &s,
                "xcodegen generate",
                "",
                "App.xcodeproj",
                &e,
                |cwd, _| {
                    let now = act.fetch_add(1, AOrd::SeqCst) + 1;
                    mc.fetch_max(now, AOrd::SeqCst);
                    rc.fetch_add(1, AOrd::SeqCst);
                    write(&cwd.join("App.xcodeproj/project.pbxproj"), "// gen\n");
                    act.fetch_sub(1, AOrd::SeqCst);
                    Ok(())
                },
            )
            .unwrap()
        }));
    }

    let results: Vec<bool> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(
        max_concurrent.load(AOrd::SeqCst),
        1,
        "per-worktree lock must prevent overlapping project_generator invocations"
    );
    assert_eq!(
        run_count.load(AOrd::SeqCst),
        1,
        "second caller must re-check .xcloom-gen-stamp after lock acquisition and skip"
    );
    assert_eq!(results.iter().filter(|&&ran| ran).count(), 1);
}

#[test]
fn confined_tree_refuses_links_and_dot_dot_on_the_way() {
    use std::os::unix::fs::symlink;
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("src");
    let outside = td.path().join("outside");
    fs::create_dir_all(root.join("real/inner")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("keep"), b"keep").unwrap();
    symlink(&outside, root.join("a")).unwrap();
    // A link that stays inside the root is refused as well: no traversal follows any link.
    symlink("real", root.join("alias")).unwrap();

    let mut tree = ConfinedTree::open(&root).unwrap();
    for bad in [
        "a",
        "a/x",
        "alias/inner",
        "real/..",
        "real/../..",
        "real//inner",
        ".",
    ] {
        assert!(tree.dir(bad, false).is_err(), "{bad}");
    }
    assert!(tree.dir("real/inner", false).is_ok());
    assert!(tree.dir("missing", false).is_err());

    // With `create`, the links are unlinked and real directories made in their place.
    tree.dir("a/x", true).unwrap();
    tree.dir("alias/inner", true).unwrap();
    for rel in ["a", "a/x", "alias", "alias/inner"] {
        let m = fs::symlink_metadata(root.join(rel)).unwrap();
        assert!(m.is_dir() && !m.file_type().is_symlink(), "{rel}");
    }
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 1);
    assert_eq!(fs::read(outside.join("keep")).unwrap(), b"keep");
    assert!(root.join("real/inner").is_dir());

    // The root itself must not be a link.
    let link_root = td.path().join("src-link");
    symlink(&root, &link_root).unwrap();
    assert!(ConfinedTree::open(&link_root).is_err());
}

#[test]
fn confined_write_replaces_links_hard_links_and_unreadable_files() {
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("src");
    let outside = td.path().join("outside");
    fs::create_dir_all(root.join("dir")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("victim"), b"same").unwrap();
    fs::write(outside.join("linked"), b"same").unwrap();
    symlink(outside.join("victim"), root.join("link.txt")).unwrap();
    fs::hard_link(outside.join("linked"), root.join("dir/hard.txt")).unwrap();
    fs::write(root.join("locked.txt"), b"same").unwrap();
    fs::set_permissions(root.join("locked.txt"), fs::Permissions::from_mode(0o000)).unwrap();
    fs::create_dir_all(root.join("was-a-dir/sub")).unwrap();

    let mut tree = ConfinedTree::open(&root).unwrap();
    for rel in ["link.txt", "dir/hard.txt", "locked.txt", "was-a-dir"] {
        write_confined_file(&mut tree, rel, b"same", Some(0o640)).unwrap();
        let m = fs::symlink_metadata(root.join(rel)).unwrap();
        assert!(m.is_file() && m.nlink() == 1, "{rel}");
        assert_eq!(m.permissions().mode() & 0o777, 0o640, "{rel}");
        assert_eq!(fs::read(root.join(rel)).unwrap(), b"same", "{rel}");
    }
    assert_eq!(fs::read(outside.join("victim")).unwrap(), b"same");
    let linked = fs::symlink_metadata(outside.join("linked")).unwrap();
    assert_eq!(linked.nlink(), 1);
    // An identical, private regular file is left alone (same inode).
    let before = fs::symlink_metadata(root.join("link.txt")).unwrap().ino();
    write_confined_file(&mut tree, "link.txt", b"same", Some(0o640)).unwrap();
    assert_eq!(
        fs::symlink_metadata(root.join("link.txt")).unwrap().ino(),
        before
    );
    // No temporary file is left behind.
    let names: Vec<_> = fs::read_dir(&root)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        names.iter().all(|n| !n.starts_with(".xcloom-")),
        "{names:?}"
    );
}

#[test]
fn tree_state_link_is_neither_read_nor_written_through() {
    use std::os::unix::fs::symlink;
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("src");
    let blobs = td.path().join("blobs");
    let outside = td.path().join("forged-state.json");
    let body = b"print(1)\n";
    let digest = hex::encode(Sha256::digest(body));
    fs::create_dir_all(blobs.join(&digest[..2])).unwrap();
    fs::write(blobs.join(&digest[..2]).join(&digest), body).unwrap();
    fs::create_dir_all(&root).unwrap();
    fs::write(&outside, b"{}").unwrap();
    symlink(&outside, root.join(TREE_STATE_FILENAME)).unwrap();
    let specs = vec![ManifestFileSpec {
        path: "Main.swift".into(),
        sha256: digest,
        size: body.len() as u64,
        mode: 0o644,
    }];
    let rep = sync_tree_from_blob_cache_specs(&specs, &blobs, &root).unwrap();
    assert_eq!(rep.files_written, 1);
    assert_eq!(fs::read(&outside).unwrap(), b"{}");
    let m = fs::symlink_metadata(root.join(TREE_STATE_FILENAME)).unwrap();
    assert!(m.is_file());
    assert!(load_tree_state(&root).contains_key("Main.swift"));

    // The worker's own blob cache may be reached through an operator's link, and a
    // predictable temporary name a build planted is not written through.
    let linked_blobs = td.path().join("blobs-link");
    symlink(&blobs, &linked_blobs).unwrap();
    let other = td.path().join("other");
    fs::create_dir_all(&other).unwrap();
    let decoy = td.path().join("decoy");
    fs::write(&decoy, b"decoy").unwrap();
    // Other tests advance the shared counter too, so plant a window wide enough to catch concurrent bumps.
    const WINDOW: u64 = 64;
    let next = TMP_SEQ.load(Ordering::Relaxed);
    for seq in next..next + WINDOW {
        let name = format!(".xcloom-sync-tmp-{}-{seq}", std::process::id());
        symlink(&decoy, other.join(name)).unwrap();
    }
    sync_tree_from_blob_cache_specs(&specs, &linked_blobs, &other).unwrap();
    assert_eq!(fs::read(other.join("Main.swift")).unwrap(), body);
    assert_eq!(fs::read(&decoy).unwrap(), b"decoy");
    // The name the sync used lies in the planted window.
    assert!(
        TMP_SEQ.load(Ordering::Relaxed) <= next + WINDOW,
        "the sync must have met one planted name"
    );
}

#[test]
fn failed_generator_error_carries_its_stderr_status_and_next_step() {
    let td = tempfile::tempdir().unwrap();
    let cmd = r"printf 'Parsing project spec failed: \033[31m7:1: error: parser\033[0m\n' >&2; printf '    sources: [Sources\n\n' >&2; exit 3";
    let err = run_or_skip_project_generator(td.path(), cmd, "", "", &HashMap::new()).unwrap_err();
    let failed = ProjectGeneratorFailed::find(&err).expect("typed generator failure");
    assert_eq!(failed.status, "exit 3");
    assert_eq!(
        failed.stderr_head,
        "Parsing project spec failed: 7:1: error: parser\n    sources: [Sources"
    );
    let msg = format!("{err:#}");
    assert!(
        msg.starts_with(&format!(
            "project_generator '{cmd}' failed (exit 3): Parsing project spec failed: 7:1"
        )),
        "{msg}"
    );
    let cause = failed.likely_cause();
    assert!(
        cause.contains("It reported \"Parsing project spec failed: 7:1: error: parser\". Fix"),
        "{cause}"
    );
    assert!(!cause.contains("--engine xcodebuild"), "{cause}");
    assert_eq!(failed.next_command(), cmd);

    // A generator that fails silently still says so instead of quoting nothing.
    let err =
        run_or_skip_project_generator(td.path(), "exit 1", "", "", &HashMap::new()).unwrap_err();
    let failed = ProjectGeneratorFailed::find(&err).unwrap();
    assert_eq!(failed.stderr_head, "");
    assert_eq!(
        format!("{err:#}"),
        "project_generator 'exit 1' failed (exit 1)"
    );
    assert!(failed
        .likely_cause()
        .contains("It wrote nothing to stderr."));
}

#[test]
fn generator_stderr_head_is_capped_by_lines_and_bytes() {
    let many: String = (1..=30).map(|i| format!("line {i}\n")).collect();
    let head = generator_stderr_head(&many);
    assert_eq!(head.lines().count(), GENERATOR_STDERR_MAX_LINES + 1);
    assert!(head.starts_with("line 1\nline 2\n"), "{head}");
    assert!(head.ends_with("line 20\n..."), "{head}");

    // A long line of multi-byte characters is cut on a character boundary.
    let wide = "é".repeat(GENERATOR_STDERR_MAX_BYTES);
    let head = generator_stderr_head(&wide);
    let body = head.strip_suffix("\n...").expect("marked as cut");
    assert!(body.len() <= GENERATOR_STDERR_MAX_BYTES);
    assert!(body.chars().all(|c| c == 'é'));

    assert_eq!(generator_stderr_head("\n \n"), "");
}

#[test]
fn generated_container_discovery_ignores_internal_projects_and_incomplete_output() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    for name in [
        "project.xcworkspace/contents.xcworkspacedata",
        "ios/Pods.xcodeproj/project.pbxproj",
    ] {
        let p = root.join(name);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, "").unwrap();
    }
    let workspace = "iosApp/App.xcworkspace";
    let project = "macos/Demo.xcodeproj";
    fs::create_dir_all(root.join(workspace)).unwrap();
    fs::create_dir_all(root.join(project)).unwrap();
    assert!(!has_generated_xcode_container(root, "", ""));
    fs::write(root.join(project).join("project.xcproj"), "{}").unwrap();
    assert!(has_generated_xcode_container(root, "", ""));
    assert!(!has_generated_xcode_container(root, workspace, project));
    fs::write(root.join(workspace).join("contents.xcworkspacedata"), "").unwrap();
    assert!(has_generated_xcode_container(root, workspace, project));
    fs::remove_file(root.join(project).join("project.xcproj")).unwrap();
    assert!(has_generated_xcode_container(root, "", ""));
    assert!(!has_generated_xcode_container(root, workspace, project));
}

#[test]
fn generator_stamp_tracks_generated_membership_but_ignores_xcode_user_state() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let runs = Cell::new(0);
    assert!(run_counting(root, &runs));
    let proj = root.join("App.xcodeproj");
    write(&proj.join("xcuserdata/dev/UI.xcuserstate"), "window");
    write(
        &proj.join("project.xcworkspace/contents.xcworkspacedata"),
        "internal",
    );
    write(
        &proj.join("xcshareddata/swiftpm/Package.resolved"),
        "resolution",
    );
    assert!(!run_counting(root, &runs));
    for name in [
        "App.xcodeproj/project.pbxproj",
        "App.xcodeproj/xcshareddata/xcschemes/App.xcscheme",
        "App.xcworkspace/contents.xcworkspacedata",
        "Other.xcodeproj/project.xcproj",
    ] {
        let path = root.join(name);
        write(&path, "first");
        assert!(run_counting(root, &runs), "{name}");
        assert!(!run_counting(root, &runs), "{name}");
        write(&path, "other");
        assert!(run_counting(root, &runs), "changed {name}");
    }
}

#[test]
fn pod_install_stamp_refresh_prevents_next_build_from_regenerating_and_wiping_pods() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write(&root.join("project.yml"), "name: App\n");
    let env = HashMap::new();
    let cmd = "xcodegen generate";
    let pbx = root.join("App.xcodeproj/project.pbxproj");
    let ws = root.join("App.xcworkspace/contents.xcworkspacedata");

    // 1. No stamp yet -> refresh is a no-op returning Ok(false).
    assert!(!refresh_project_generator_stamp_if_present(root, cmd, &env).unwrap());
    assert!(!root.join(GEN_STAMP_FILENAME).exists());

    // 2. Initial xcodegen generate writes App.xcodeproj/project.pbxproj and .xcloom-gen-stamp.
    let gen_runs = Cell::new(0);
    let ran1 =
        run_or_skip_project_generator_with_env(root, cmd, "", "App.xcodeproj", &env, |_, _| {
            gen_runs.set(gen_runs.get() + 1);
            write(&pbx, "// generated by xcodegen\n");
            Ok(())
        })
        .unwrap();
    assert!(ran1);
    assert_eq!(gen_runs.get(), 1);
    assert!(root.join(GEN_STAMP_FILENAME).is_file());

    // 3. Simulate `pod install` modifying project.pbxproj and creating App.xcworkspace.
    write(&pbx, "// generated by xcodegen\n// Pods-App build phases\n");
    write(&ws, "<Workspace version = \"1.0\"></Workspace>\n");

    // Without refresh, generated_project_is_current would be false (so xcodegen would wipe Pods).
    assert!(!generated_project_is_current(root, cmd, "", "App.xcodeproj", &env).unwrap());

    // 4. Refresh stamp after pod install -> next run_or_skip_project_generator skips regeneration!
    assert!(refresh_project_generator_stamp_if_present(root, cmd, &env).unwrap());
    let ran2 =
        run_or_skip_project_generator_with_env(root, cmd, "", "App.xcodeproj", &env, |_, _| {
            gen_runs.set(gen_runs.get() + 1);
            write(&pbx, "// WIPED BY XCODEGEN\n");
            Ok(())
        })
        .unwrap();
    assert!(!ran2, "generator must skip after pod install stamp refresh");
    assert_eq!(gen_runs.get(), 1);
    assert!(
        fs::read_to_string(&pbx)
            .unwrap()
            .contains("Pods-App build phases"),
        "Pods modifications in project.pbxproj must stay intact"
    );

    // 5. Real input edit (project.yml) STILL triggers regeneration.
    write(&root.join("project.yml"), "name: App\noptions: {}\n");
    let ran3 =
        run_or_skip_project_generator_with_env(root, cmd, "", "App.xcodeproj", &env, |_, _| {
            gen_runs.set(gen_runs.get() + 1);
            write(&pbx, "// regenerated after project.yml change\n");
            Ok(())
        })
        .unwrap();
    assert!(
        ran3,
        "project.yml change must still invalidate the refreshed stamp"
    );
    assert_eq!(gen_runs.get(), 2);
}
