use super::*;
use tempfile::TempDir;

fn run_git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.fsync=none",
            "-c",
            "gc.auto=0",
        ])
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn snapshot_dir_recursive(base: &Path, cur: &Path, out: &mut Vec<(PathBuf, Vec<u8>, u32)>) {
    let entries = match fs::read_dir(cur) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => panic!("read_dir {}: {e}", cur.display()),
    };
    for ent in entries {
        let Ok(ent) = ent else { continue };
        let name = ent.file_name();
        if name.to_string_lossy().ends_with(".lock") {
            continue;
        }
        let path = ent.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => panic!("symlink_metadata {}: {e}", path.display()),
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            snapshot_dir_recursive(base, &path, out);
        } else if meta.is_file() {
            let bytes = match fs::read(&path) {
                Ok(b) => b,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => panic!("read {}: {e}", path.display()),
            };
            #[cfg(unix)]
            let mode = {
                use std::os::unix::fs::PermissionsExt;
                meta.permissions().mode() & 0o777
            };
            #[cfg(not(unix))]
            let mode = 0o644;
            let rel = path.strip_prefix(base).unwrap().to_path_buf();
            out.push((rel, bytes, mode));
        }
    }
}

fn materialize_dir_snapshot(snapshot: &[(PathBuf, Vec<u8>, u32)], dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for (rel, bytes, mode) in snapshot {
        let dst_p = dst.join(rel);
        if let Some(parent) = dst_p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&dst_p, bytes).unwrap();
        #[cfg(unix)]
        if *mode != 0o644 {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dst_p, fs::Permissions::from_mode(*mode));
        }
        #[cfg(not(unix))]
        let _ = mode;
    }
}

/// A repository with one commit and a second worktree of the same commit.
fn repo_with_two_worktrees() -> (TempDir, PathBuf, PathBuf) {
    // Capture both worktrees (`a` and `b`) once into an immutable in-memory snapshot with a
    // root-path placeholder so every test materializes identical git worktrees in <1ms with
    // zero `git worktree add` subprocesses or lockfile races.
    const ROOT_PLACEHOLDER: &str = "__XCLOOM_SEED_WORKTREE_ROOT__";
    static SEED_AB: std::sync::OnceLock<Vec<(PathBuf, Vec<u8>, u32)>> = std::sync::OnceLock::new();
    let seed = SEED_AB.get_or_init(|| {
        let td = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(td.path()).unwrap();
        let a = root.join("a");
        fs::create_dir_all(a.join("Sources")).unwrap();
        fs::write(a.join("Sources/App.swift"), "let x = 1\n").unwrap();
        fs::write(a.join(".gitignore"), "Secrets.xcconfig\nPods/\n.env\n").unwrap();
        run_git(&root, &["init", "-q", "-b", "main", "a"]);
        let _ = fs::remove_dir_all(a.join(".git/hooks"));
        let cfg_path = a.join(".git/config");
        if let Ok(mut cfg) = fs::read_to_string(&cfg_path) {
            cfg.push_str(
                "\n[core]\n\tfsync = none\n\tfsmonitor = false\n[gc]\n\tauto = 0\n[commit]\n\tgpgsign = false\n",
            );
            let _ = fs::write(&cfg_path, cfg);
        }
        run_git(&a, &["add", "-A"]);
        run_git(&a, &["commit", "-q", "-m", "one"]);
        let _ = fs::remove_dir_all(a.join(".git/logs"));
        let b = root.join("b");
        run_git(
            &a,
            &[
                "worktree",
                "add",
                "-q",
                "--detach",
                b.to_str().unwrap(),
                "HEAD",
            ],
        );
        let _ = fs::remove_dir_all(a.join(".git/worktrees/b/logs"));
        let root_str = root.to_string_lossy().into_owned();
        for p in [b.join(".git"), a.join(".git/worktrees/b/gitdir")] {
            let text = fs::read_to_string(&p).unwrap();
            assert!(
                text.contains(&root_str),
                "expected {} to contain seed root {}",
                p.display(),
                root_str
            );
            fs::write(&p, text.replace(&root_str, ROOT_PLACEHOLDER)).unwrap();
        }
        let mut snap = Vec::new();
        snapshot_dir_recursive(&root, &root, &mut snap);
        snap.sort_by(|x, y| x.0.cmp(&y.0));
        snap
    });

    let td = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(td.path()).unwrap();
    materialize_dir_snapshot(seed, &root);
    let root_str = root.to_string_lossy().into_owned();
    let a = root.join("a");
    let b = root.join("b");
    for p in [b.join(".git"), a.join(".git/worktrees/b/gitdir")] {
        let text = fs::read_to_string(&p).unwrap();
        fs::write(&p, text.replace(ROOT_PLACEHOLDER, &root_str)).unwrap();
    }
    (td, a, b)
}

fn configure_fast_git_repo(repo: &Path) {
    let _ = fs::remove_dir_all(repo.join(".git/hooks"));
    let cfg_path = repo.join(".git/config");
    if let Ok(mut cfg) = fs::read_to_string(&cfg_path) {
        cfg.push_str(
            "\n[core]\n\tfsync = none\n\tfsmonitor = false\n[gc]\n\tauto = 0\n[commit]\n\tgpgsign = false\n",
        );
        let _ = fs::write(&cfg_path, cfg);
    }
}

#[test]
fn two_worktrees_of_one_commit_share_a_fingerprint_until_a_file_differs() {
    let (_td, a, b) = repo_with_two_worktrees();
    let _gate = crate::worktree_cache::CHILD_PROCESS_GATE
        .read()
        .unwrap_or_else(|e| e.into_inner());
    let fa = tree_fingerprint(&a).unwrap();
    let fb = tree_fingerprint(&b).unwrap();
    assert_eq!(fa, fb);
    assert_eq!(fa.hashed_files, 0);

    // Tool-owned names do not count, wherever they are and whether ignored or not.
    fs::create_dir_all(a.join(".xcloom/dev-patches")).unwrap();
    fs::write(a.join(".xcloom/dev-patches/p.dylib"), "x").unwrap();
    fs::create_dir_all(a.join("App.xcodeproj/xcuserdata")).unwrap();
    fs::write(a.join("App.xcodeproj/xcuserdata/u.plist"), "x").unwrap();
    fs::write(a.join(".DS_Store"), "x").unwrap();
    assert_eq!(tree_fingerprint(&a).unwrap(), fb);

    // A changed tracked file.
    fs::write(b.join("Sources/App.swift"), "let x = 2\n").unwrap();
    let changed = tree_fingerprint(&b).unwrap();
    assert_ne!(changed.base, fb.base);
    fs::write(b.join("Sources/App.swift"), "let x = 1\n").unwrap();
    assert_eq!(tree_fingerprint(&b).unwrap(), fb);

    // An untracked file, then the same change staged.
    fs::write(b.join("Sources/New.swift"), "let y = 1\n").unwrap();
    let untracked = tree_fingerprint(&b).unwrap();
    assert_ne!(untracked.base, fb.base);
    run_git(&b, &["add", "Sources/New.swift"]);
    assert_eq!(tree_fingerprint(&b).unwrap().base, untracked.base);
    run_git(&b, &["rm", "-q", "--cached", "Sources/New.swift"]);
    fs::remove_file(b.join("Sources/New.swift")).unwrap();

    // A deleted tracked file.
    fs::remove_file(b.join("Sources/App.swift")).unwrap();
    assert_ne!(tree_fingerprint(&b).unwrap().base, fb.base);

    // A request digest follows the tree and every part the caller names.
    let parts = |scheme: &str| vec!["build".to_string(), scheme.to_string()];
    let r = request_digest(&a, &parts("App")).unwrap();
    assert_eq!(r, request_digest(&a, &parts("App")).unwrap());
    assert_ne!(r, request_digest(&a, &parts("Other")).unwrap());
    assert_ne!(r, request_digest(&b, &parts("App")).unwrap());
}

#[test]
fn ignored_files_are_part_of_the_key_and_are_reported_separately() {
    let (_td, a, b) = repo_with_two_worktrees();
    let _gate = crate::worktree_cache::CHILD_PROCESS_GATE
        .read()
        .unwrap_or_else(|e| e.into_inner());
    fs::write(a.join("Secrets.xcconfig"), "KEY = 1\n").unwrap();
    fs::create_dir_all(a.join("Pods/Lib")).unwrap();
    fs::write(a.join("Pods/Lib/lib.m"), "int f;\n").unwrap();
    let fa = tree_fingerprint(&a).unwrap();
    let fb = tree_fingerprint(&b).unwrap();
    assert_eq!(
        fa.base, fb.base,
        "ignored files do not change the base digest"
    );
    assert_eq!(
        fa.ignored.keys().cloned().collect::<Vec<_>>(),
        vec!["Pods/Lib/lib.m".to_string(), "Secrets.xcconfig".to_string()]
    );
    assert_ne!(reuse_key("c", &fa), reuse_key("c", &fb));

    // The same ignored files with the same content give the same key.
    fs::write(b.join("Secrets.xcconfig"), "KEY = 1\n").unwrap();
    fs::create_dir_all(b.join("Pods/Lib")).unwrap();
    fs::write(b.join("Pods/Lib/lib.m"), "int f;\n").unwrap();
    assert_eq!(
        reuse_key("c", &fa),
        reuse_key("c", &tree_fingerprint(&b).unwrap())
    );
    fs::write(b.join("Secrets.xcconfig"), "KEY = 2\n").unwrap();
    assert_ne!(
        reuse_key("c", &fa),
        reuse_key("c", &tree_fingerprint(&b).unwrap())
    );
}

#[test]
fn checkouts_the_key_cannot_describe_are_refused_with_a_reason() {
    let (_td, a, b) = repo_with_two_worktrees();
    let _gate = crate::worktree_cache::CHILD_PROCESS_GATE
        .read()
        .unwrap_or_else(|e| e.into_inner());
    // A nested worktree of the same repository is another checkout, not an input.
    let nested = a.join("agents/wt");
    run_git(
        &a,
        &[
            "worktree",
            "add",
            "-q",
            "--detach",
            nested.to_str().unwrap(),
            "HEAD",
        ],
    );
    assert_eq!(
        tree_fingerprint(&a).unwrap().base,
        tree_fingerprint(&b).unwrap().base
    );

    run_git(
        &b,
        &["update-index", "--assume-unchanged", "Sources/App.swift"],
    );
    fs::write(b.join("Sources/App.swift"), "let x = 3\n").unwrap();
    let err = tree_fingerprint(&b).unwrap_err();
    assert!(err.contains("assume-unchanged"), "{err}");
    run_git(
        &b,
        &["update-index", "--no-assume-unchanged", "Sources/App.swift"],
    );
    fs::write(b.join("Sources/App.swift"), "let x = 1\n").unwrap();

    #[cfg(unix)]
    {
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("h.h"), "int g;\n").unwrap();
        std::os::unix::fs::symlink(outside.path().join("h.h"), b.join("Sources/h.h")).unwrap();
        run_git(&b, &["add", "Sources/h.h"]);
        let err = tree_fingerprint(&b).unwrap_err();
        assert!(err.contains("outside the checkout"), "{err}");
        run_git(&b, &["rm", "-q", "--cached", "Sources/h.h"]);
        // The same link untracked is refused as well.
        let err = tree_fingerprint(&b).unwrap_err();
        assert!(err.contains("outside the checkout"), "{err}");
    }

    let plain = tempfile::tempdir().unwrap();
    assert!(tree_fingerprint(plain.path()).is_err());
}

fn identity<'a>(
    cmd: &'a [String],
    env: &'a HashMap<String, String>,
    wt: &'a Path,
    dd: &'a Path,
    cache: &'a Path,
) -> BuildIdentity<'a> {
    BuildIdentity {
        command: cmd,
        build_env: env,
        worktree: wt,
        derived_data: dd,
        cache_base: cache,
        socket_dir: Path::new("/tmp/xcloom-0/none"),
        xcode_build: "27A1",
    }
}

#[test]
fn config_digest_ignores_per_worktree_paths_and_nothing_else() {
    let env: HashMap<String, String> = [("HOME".to_string(), "/Users/u".to_string())].into();
    let cmd = |wt: &str, dd: &str, cfg: &str| -> Vec<String> {
        vec![
            "/usr/bin/xcodebuild".into(),
            "build".into(),
            "-configuration".into(),
            cfg.into(),
            "-derivedDataPath".into(),
            dd.into(),
            format!("SWIFT_FLAGS=-file-prefix-map {wt}=/^wt -I {dd}/x"),
        ]
    };
    let cache = Path::new("/c");
    let (c1, c2) = (
        cmd("/w/one", "/c/dd/one", "Debug"),
        cmd("/w/two", "/c/dd/two", "Debug"),
    );
    let d1 = config_digest(&identity(
        &c1,
        &env,
        Path::new("/w/one"),
        Path::new("/c/dd/one"),
        cache,
    ));
    let d2 = config_digest(&identity(
        &c2,
        &env,
        Path::new("/w/two"),
        Path::new("/c/dd/two"),
        cache,
    ));
    assert_eq!(d1, d2);
    let c3 = cmd("/w/two", "/c/dd/two", "Release");
    assert_ne!(
        d1,
        config_digest(&identity(
            &c3,
            &env,
            Path::new("/w/two"),
            Path::new("/c/dd/two"),
            cache
        ))
    );
    let env2: HashMap<String, String> = [("HOME".to_string(), "/Users/v".to_string())].into();
    assert_ne!(
        d1,
        config_digest(&identity(
            &c2,
            &env2,
            Path::new("/w/two"),
            Path::new("/c/dd/two"),
            cache
        ))
    );
    let mut other_xcode = identity(
        &c2,
        &env,
        Path::new("/w/two"),
        Path::new("/c/dd/two"),
        cache,
    );
    other_xcode.xcode_build = "27B2";
    assert_ne!(d1, config_digest(&other_xcode));
}

/// Stand-in for what `xcodebuild` leaves behind: products and a build database.
fn fake_real_build(dd: &Path, subdir: &str, body: &str) {
    let app = dd.join("Build/Products").join(subdir).join("App.app");
    fs::create_dir_all(&app).unwrap();
    fs::write(app.join("App"), body).unwrap();
    fs::write(app.join("Info.plist"), "plist").unwrap();
    fs::create_dir_all(dd.join("Build/Intermediates.noindex/XCBuildData")).unwrap();
}

#[test]
fn a_built_tree_is_returned_in_place_and_cloned_beside_another_worktrees_build() {
    let (td, a, b) = repo_with_two_worktrees();
    let _gate = crate::worktree_cache::CHILD_PROCESS_GATE
        .read()
        .unwrap_or_else(|e| e.into_inner());
    let cache = td.path().join("cache");
    let (dd_a, dd_b) = (cache.join("dd/a"), cache.join("dd/b"));
    let env = HashMap::new();
    let sub = "Debug-iphonesimulator";
    let cmd_a: Vec<String> = vec![
        "xcodebuild".into(),
        "-derivedDataPath".into(),
        dd_a.to_string_lossy().into_owned(),
    ];
    let cmd_b: Vec<String> = vec![
        "xcodebuild".into(),
        "-derivedDataPath".into(),
        dd_b.to_string_lossy().into_owned(),
    ];
    let diags = json!([{ "severity": "warning", "file": format!("{}/Sources/App.swift", a.display()), "line": 1 }]);

    // First build in A: nothing to reuse; it is stored afterwards.
    let mut s = ReuseSession::with_enabled(&a, &dd_a, &cache, sub, true);
    let id_a = identity(&cmd_a, &env, &a, &dd_a, &cache);
    assert!(s.try_reuse(&id_a).is_none());
    assert_eq!(s.json()["state"], "miss");
    s.before_real_build();
    fake_real_build(&dd_a, sub, "binary-1");
    s.after_real_build(&id_a, &diags, "", true);
    assert_eq!(s.json()["stored"], true, "{}", s.json());

    // A again, nothing changed: its own products, no clone.
    let mut s = ReuseSession::with_enabled(&a, &dd_a, &cache, sub, true);
    let hit = s.try_reuse(&id_a).expect("in-place hit");
    assert_eq!(s.json()["state"], "current");
    assert!(hit
        .app_path
        .unwrap()
        .starts_with(dd_a.join("Build/Products").to_str().unwrap()));

    // B at the same tree: a clone beside `Build/`, diagnostics pointing into B.
    let mut s = ReuseSession::with_enabled(&b, &dd_b, &cache, sub, true);
    s.set_request(Some("request-1".into()), json!({ "scheme": "App" }));
    let id_b = identity(&cmd_b, &env, &b, &dd_b, &cache);
    let hit = s.try_reuse(&id_b).expect("clone hit");
    assert_eq!(s.json()["state"], "cloned");
    assert_eq!(s.json()["from_worktree"], json!(a.to_string_lossy()));
    let clone_b = PathBuf::from(hit.app_path.unwrap());
    assert!(clone_b.starts_with(dd_b.join(REUSED_DIR)));
    assert!(
        !dd_b.join("Build").exists(),
        "a clone never writes into Build/"
    );
    assert_eq!(fs::read_to_string(clone_b.join("App")).unwrap(), "binary-1");
    assert_eq!(
        hit.diagnostics[0]["file"],
        json!(format!("{}/Sources/App.swift", b.display()))
    );
    // Asking again returns the clone that is already there.
    let mut s = ReuseSession::with_enabled(&b, &dd_b, &cache, sub, true);
    assert!(s.try_reuse(&id_b).is_some());
    assert_eq!(s.json()["state"], "current");
    assert_eq!(s.json()["products"], "cloned");
    // So does an identical request that finds the build lock taken, and only that request.
    let (hit, report, answer) =
        cloned_answer_for_request(&dd_b, "request-1").expect("clone for the same request");
    assert_eq!(PathBuf::from(hit.app_path.unwrap()), clone_b);
    assert_eq!(report["while_another_build_runs"], true);
    assert_eq!(answer["scheme"], "App");
    assert!(cloned_answer_for_request(&dd_b, "request-2").is_none());
    assert!(
        cloned_answer_for_request(&dd_a, "request-1").is_none(),
        "built products are not answered this way"
    );

    // The background build of B: it does not answer from the clone and leaves it in place
    // while it runs; once it has recorded real products, those are what B returns.
    let mut bg = ReuseSession::with_enabled(&b, &dd_b, &cache, sub, true);
    bg.rebuild = true;
    assert!(bg.try_reuse(&id_b).is_none());
    bg.before_real_build();
    assert!(clone_b.join("App").is_file());
    fake_real_build(&dd_b, sub, "binary-1b");
    bg.after_real_build(&id_b, &json!([]), "", true);
    assert_eq!(bg.json()["stored"], true, "{}", bg.json());
    assert!(
        clone_b.join("App").is_file(),
        "callers may still hold the clone's path"
    );
    let mut s = ReuseSession::with_enabled(&b, &dd_b, &cache, sub, true);
    let hit = s
        .try_reuse(&id_b)
        .expect("in-place hit after the background build");
    assert_eq!(s.json()["products"], "built");
    let built_b = PathBuf::from(hit.app_path.unwrap());
    assert_eq!(
        fs::read_to_string(built_b.join("App")).unwrap(),
        "binary-1b"
    );

    // B is edited: no reuse, and the clone is gone before the real build.
    fs::write(b.join("Sources/App.swift"), "let x = 2\n").unwrap();
    let mut s = ReuseSession::with_enabled(&b, &dd_b, &cache, sub, true);
    assert!(s.try_reuse(&id_b).is_none());
    s.before_real_build();
    assert!(!clone_b.exists());
    assert!(cloned_answer_for_request(&dd_b, "request-1").is_none());
    fake_real_build(&dd_b, sub, "binary-2");
    s.after_real_build(&id_b, &json!([]), "", true);
    assert_eq!(s.json()["stored"], true);

    // B reverted to the first tree: a clone again, and `Build/` keeps the last real build.
    fs::write(b.join("Sources/App.swift"), "let x = 1\n").unwrap();
    let mut s = ReuseSession::with_enabled(&b, &dd_b, &cache, sub, true);
    let hit = s.try_reuse(&id_b).expect("clone hit");
    assert_eq!(s.json()["state"], "cloned");
    assert_eq!(
        fs::read_to_string(PathBuf::from(hit.app_path.unwrap()).join("App")).unwrap(),
        "binary-1"
    );
    assert_eq!(fs::read_to_string(built_b.join("App")).unwrap(), "binary-2");
}

#[test]
fn changed_or_untrusted_products_are_never_returned() {
    let _gate = crate::worktree_cache::CHILD_PROCESS_GATE
        .read()
        .unwrap_or_else(|e| e.into_inner());
    let env = HashMap::new();
    let sub = "Debug-iphonesimulator";
    let cmd: Vec<String> = vec!["xcodebuild".into()];

    std::thread::scope(|sc| {
        // 1. A file edited while the build ran: nothing is stored or recorded.
        sc.spawn(|| {
            let (td, a, _b) = repo_with_two_worktrees();
            let cache = td.path().join("cache");
            let dd_a = cache.join("dd/a");
            let id_a = identity(&cmd, &env, &a, &dd_a, &cache);
            let mut s = ReuseSession::with_enabled(&a, &dd_a, &cache, sub, true);
            assert!(s.try_reuse(&id_a).is_none());
            s.before_real_build();
            fake_real_build(&dd_a, sub, "mixed");
            fs::write(a.join("Sources/App.swift"), "let x = 9\n").unwrap();
            s.after_real_build(&id_a, &json!([]), "", true);
            assert_eq!(s.json()["stored"], false);
            assert!(s.json()["not_stored_reason"]
                .as_str()
                .unwrap()
                .contains("changed while the build ran"));
            fs::write(a.join("Sources/App.swift"), "let x = 1\n").unwrap();
            let mut s = ReuseSession::with_enabled(&a, &dd_a, &cache, sub, true);
            assert!(s.try_reuse(&id_a).is_none());
        });

        // 2. Unpinned remote packages: neither recorded for this worktree nor stored for others.
        sc.spawn(|| {
            let (td, a, b) = repo_with_two_worktrees();
            let cache = td.path().join("cache");
            let (dd_a, dd_b) = (cache.join("dd/a"), cache.join("dd/b"));
            let id_a = identity(&cmd, &env, &a, &dd_a, &cache);
            let id_b = identity(&cmd, &env, &b, &dd_b, &cache);
            let mut s = ReuseSession::with_enabled(&a, &dd_a, &cache, sub, true);
            assert!(s.try_reuse(&id_a).is_none());
            s.before_real_build();
            fake_real_build(&dd_a, sub, "one");
            fs::create_dir_all(dd_a.join("SourcePackages/checkouts/dep")).unwrap();
            s.after_real_build(&id_a, &json!([]), "", false);
            assert!(s.json()["not_stored_reason"]
                .as_str()
                .unwrap()
                .contains("Package.resolved"));
            assert!(ReuseSession::with_enabled(&a, &dd_a, &cache, sub, true)
                .try_reuse(&id_a)
                .is_none());
            assert!(ReuseSession::with_enabled(&b, &dd_b, &cache, sub, true)
                .try_reuse(&id_b)
                .is_none());
        });

        // 3. A dependency file naming a header outside the checkout: not stored.
        sc.spawn(|| {
            let (td, a, _b) = repo_with_two_worktrees();
            let cache = td.path().join("cache");
            let dd_a = cache.join("dd/a");
            let id_a = identity(&cmd, &env, &a, &dd_a, &cache);
            let outside = tempfile::tempdir().unwrap();
            let header = fs::canonicalize(outside.path()).unwrap().join("ext.h");
            fs::write(&header, "int e;\n").unwrap();
            let mut s = ReuseSession::with_enabled(&a, &dd_a, &cache, sub, true);
            assert!(s.try_reuse(&id_a).is_none());
            s.before_real_build();
            fake_real_build(&dd_a, sub, "two");
            let obj = dd_a.join("Build/Intermediates.noindex/App.build");
            fs::create_dir_all(&obj).unwrap();
            fs::write(
                obj.join("m.d"),
                format!(
                    "m.o: /^wt/Sources/m.m \\\n  {} {}/Sources/App.swift\n",
                    header.display(),
                    a.display()
                ),
            )
            .unwrap();
            s.after_real_build(&id_a, &json!([]), "", true);
            assert!(
                s.json()["not_stored_reason"]
                    .as_str()
                    .unwrap()
                    .contains("ext.h"),
                "{}",
                s.json()
            );
        });

        // 4. Stored properly -> rebuilt behind XCLoom's back -> damaged stored build -> disabled.
        sc.spawn(|| {
            let (td, a, b) = repo_with_two_worktrees();
            let cache = td.path().join("cache");
            let (dd_a, dd_b) = (cache.join("dd/a"), cache.join("dd/b"));
            let id_a = identity(&cmd, &env, &a, &dd_a, &cache);
            let id_b = identity(&cmd, &env, &b, &dd_b, &cache);
            let mut s = ReuseSession::with_enabled(&a, &dd_a, &cache, sub, true);
            assert!(s.try_reuse(&id_a).is_none());
            s.before_real_build();
            fake_real_build(&dd_a, sub, "three");
            s.after_real_build(&id_a, &json!([]), "", true);
            assert_eq!(s.json()["stored"], true, "{}", s.json());
            fs::write(
                dd_a.join("Build/Products").join(sub).join("App.app/App"),
                "rebuilt elsewhere",
            )
            .unwrap();
            let mut s = ReuseSession::with_enabled(&a, &dd_a, &cache, sub, true);
            let hit = s.try_reuse(&id_a).expect("the stored build");
            assert_eq!(s.json()["state"], "cloned");
            assert_eq!(
                fs::read_to_string(PathBuf::from(hit.app_path.unwrap()).join("App")).unwrap(),
                "three"
            );

            // A damaged stored build is removed instead of cloned.
            let family = store_root(&cache).join(crate::cache_explain::repo_family_id(&a));
            let entry = fs::read_dir(&family)
                .unwrap()
                .flatten()
                .next()
                .unwrap()
                .path();
            fs::remove_file(entry.join("Products").join(sub).join("App.app/Info.plist")).unwrap();
            let mut s = ReuseSession::with_enabled(&b, &dd_b, &cache, sub, true);
            assert!(s.try_reuse(&id_b).is_none());
            assert!(s.json()["reason"].as_str().unwrap().contains("damaged"));
            assert!(!entry.exists());

            // Disabled: no reuse and nothing reported beyond "off".
            let mut off = ReuseSession::with_enabled(&b, &dd_b, &cache, sub, false);
            assert!(off.try_reuse(&id_b).is_none());
            assert_eq!(off.json()["state"], "off");
        });
    });
}

#[test]
fn store_keeps_the_most_recently_used_builds() {
    let td = tempfile::tempdir().unwrap();
    let t0 = SystemTime::now() - std::time::Duration::from_secs(1000);
    for i in 0..5u64 {
        let d = td.path().join(format!("k{i}"));
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("entry.json"), "{}").unwrap();
        fs::File::options()
            .append(true)
            .open(d.join("entry.json"))
            .unwrap()
            .set_modified(t0 + std::time::Duration::from_secs(i * 10))
            .unwrap();
    }
    trim_store(td.path(), 2);
    let mut left: Vec<String> = fs::read_dir(td.path())
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    left.sort();
    assert_eq!(left, vec!["k3", "k4"]);

    // Age: a stored build unused for longer than the limit goes, with its empty repository folder.
    let cache = tempfile::tempdir().unwrap();
    let family = store_root(cache.path()).join("family");
    for (name, age_days) in [("old", 40u64), ("recent", 3)] {
        let d = family.join(name);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("entry.json"), "{}").unwrap();
        let t = SystemTime::now() - std::time::Duration::from_secs(age_days * 24 * 3600);
        fs::File::options()
            .append(true)
            .open(d.join("entry.json"))
            .unwrap()
            .set_modified(t)
            .unwrap();
    }
    assert_eq!(
        collect_old_stored_builds(cache.path(), 0, SystemTime::now()),
        0
    );
    assert_eq!(
        collect_old_stored_builds(cache.path(), 30, SystemTime::now()),
        1
    );
    assert!(!family.join("old").exists() && family.join("recent").exists());
    assert_eq!(
        collect_old_stored_builds(cache.path(), 1, SystemTime::now()),
        1
    );
    assert!(!family.exists());
}

fn npm_lock_json(version: &str) -> String {
    serde_json::to_string_pretty(&json!({
        "name": "rn-fixture",
        "lockfileVersion": 3,
        "packages": {
            "": { "name": "rn-fixture", "version": "1.0.0" },
            "node_modules/pkg-a": {
                "version": version,
                "integrity": format!("sha512-fixture-{version}")
            }
        }
    }))
    .unwrap()
}

fn seed_node_modules(dir: &Path, lock_json: &str, file_count: usize) {
    fs::create_dir_all(dir.join("pkg-a")).unwrap();
    fs::write(dir.join(".package-lock.json"), lock_json).unwrap();
    fs::write(dir.join("pkg-a/index.js"), "module.exports = 'aaaa';\n").unwrap();
    for i in 0..file_count {
        let sub = dir.join(format!("pkg-a/f-{i:04}.js"));
        fs::write(sub, format!("exports.v = {i};\n")).unwrap();
    }
}

#[test]
fn dep_snapshot_stamp_keys_node_modules_and_pods_and_excludes_from_loose_cap() {
    let td = tempfile::tempdir().unwrap();
    let _gate = crate::worktree_cache::CHILD_PROCESS_GATE
        .read()
        .unwrap_or_else(|e| e.into_inner());
    let root = fs::canonicalize(td.path()).unwrap();
    let a = root.join("wt-a");
    fs::create_dir_all(a.join("Sources")).unwrap();
    fs::create_dir_all(a.join("ios")).unwrap();
    fs::write(a.join("Sources/App.swift"), "let x = 1\n").unwrap();
    fs::write(a.join(".gitignore"), "node_modules/\nios/Pods/\n").unwrap();
    let lock_json = npm_lock_json("1.2.3");
    fs::write(a.join("package-lock.json"), &lock_json).unwrap();
    let podfile_lock = "PODS:\n  - DemoPod (1.0.0)\nPODFILE CHECKSUM: deadbeef\n";
    fs::write(a.join("ios/Podfile.lock"), podfile_lock).unwrap();
    run_git(&root, &["init", "-q", "-b", "main", "wt-a"]);
    configure_fast_git_repo(&a);
    run_git(&a, &["add", "-A"]);
    run_git(&a, &["commit", "-q", "-m", "init"]);

    let b = root.join("wt-b");
    run_git(
        &a,
        &[
            "worktree",
            "add",
            "-q",
            "--detach",
            b.to_str().unwrap(),
            "HEAD",
        ],
    );

    let cache = root.join("cache");
    let store_root = dep_snapshot_store_root(&cache);
    let store = xcloom_frameworks::DepSnapshotStore::open(&store_root).unwrap();

    // Capture genuine node_modules (12 files, above our tight test cap of 10) and Pods.
    let src_nm = root.join("seed/node_modules");
    seed_node_modules(&src_nm, &lock_json, 12);
    let nm_key =
        xcloom_frameworks::DepSnapshotKey::for_node_modules(&a.join("package-lock.json"), "node22")
            .unwrap();
    let nm_cap = store
        .capture_snapshot(&nm_key, &a.join("package-lock.json"), &src_nm)
        .unwrap();

    let src_pods = root.join("seed/Pods");
    fs::create_dir_all(src_pods.join("DemoPod")).unwrap();
    fs::write(src_pods.join("Manifest.lock"), podfile_lock).unwrap();
    fs::write(
        src_pods.join("DemoPod/Demo.m"),
        "int demo(void) { return 1; }\n",
    )
    .unwrap();
    let pods_key =
        xcloom_frameworks::DepSnapshotKey::for_pods(&a.join("ios/Podfile.lock"), "ios-xcode27")
            .unwrap();
    let pods_cap = store
        .capture_snapshot(&pods_key, &a.join("ios/Podfile.lock"), &src_pods)
        .unwrap();

    // Restore into both worktrees; store writes store-side restore records.
    let rest_a_nm = store
        .restore_snapshot(&nm_key, &a, &a.join("node_modules"))
        .unwrap()
        .expect("node_modules snapshot hit");
    let rest_a_pods = store
        .restore_snapshot(&pods_key, &a, &a.join("ios/Pods"))
        .unwrap()
        .expect("Pods snapshot hit");
    store
        .restore_snapshot(&nm_key, &b, &b.join("node_modules"))
        .unwrap()
        .expect("wt-b node_modules hit");
    store
        .restore_snapshot(&pods_key, &b, &b.join("ios/Pods"))
        .unwrap()
        .expect("wt-b Pods hit");

    // Tight loose-file cap of 10: verified snapshots are excluded from the cap and produce
    // `snap:<kind>:<tree_digest>` entries with 0 hashed loose files.
    let fp_a = tree_fingerprint_inner(&a, Some(&store_root), 10, MAX_LOOSE_BYTES)
        .expect("verified dep snapshots must bypass loose-file cap");
    let fp_b = tree_fingerprint_inner(&b, Some(&store_root), 10, MAX_LOOSE_BYTES)
        .expect("second worktree verified dep snapshots must also bypass loose-file cap");
    assert_eq!(fp_a, fp_b);
    assert_eq!(fp_a.hashed_files, 0);
    assert_eq!(
        fp_a.ignored.get("node_modules").map(String::as_str),
        Some(format!("snap:node_modules:{}", nm_cap.tree_digest).as_str())
    );
    assert_eq!(rest_a_nm.tree_digest, nm_cap.tree_digest);
    assert_eq!(
        fp_a.ignored.get("ios/Pods").map(String::as_str),
        Some(format!("snap:pods:{}", pods_cap.tree_digest).as_str())
    );
    assert_eq!(rest_a_pods.tree_digest, pods_cap.tree_digest);
    assert_eq!(reuse_key("cfg", &fp_a), reuse_key("cfg", &fp_b));

    // Untrusted path (`dep_snapshot_store = None`): MUST NOT consult the snapshot store,
    // so it hashes every loose file and trips the 10-file cap.
    let err_untrusted = tree_fingerprint_inner(&a, None, 10, MAX_LOOSE_BYTES).unwrap_err();
    assert!(
        err_untrusted.contains("more than 10 untracked or ignored files"),
        "expected cap enforcement without store, got: {err_untrusted}"
    );
}

#[test]
fn dep_snapshot_stamp_falls_back_on_all_four_bypasses_and_forged_worktree_json() {
    let td = tempfile::tempdir().unwrap();
    let _gate = crate::worktree_cache::CHILD_PROCESS_GATE
        .read()
        .unwrap_or_else(|e| e.into_inner());
    let root = fs::canonicalize(td.path()).unwrap();
    let repo = root.join("repo");
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::write(repo.join("Sources/App.swift"), "let x = 1\n").unwrap();
    fs::write(repo.join(".gitignore"), "node_modules/\n").unwrap();
    let lock_json = npm_lock_json("2.0.0");
    fs::write(repo.join("package-lock.json"), &lock_json).unwrap();
    run_git(&root, &["init", "-q", "-b", "main", "repo"]);
    configure_fast_git_repo(&repo);
    run_git(&repo, &["add", "-A"]);
    run_git(&repo, &["commit", "-q", "-m", "init"]);

    let store_root = root.join("cache/dep-snapshots");
    let store = xcloom_frameworks::DepSnapshotStore::open(&store_root).unwrap();

    // 0. Forged worktree JSON stamp without a store-side restore record must be ignored!
    let nm_dir = repo.join("node_modules");
    seed_node_modules(&nm_dir, &lock_json, 5);
    fs::write(
        nm_dir.join(xcloom_frameworks::STAMP_FILE_NAME),
        serde_json::to_vec(&json!({
            "canonical_target_path": nm_dir,
            "kind": "node_modules",
            "lockfile_path": "package-lock.json",
            "lockfile_sha256": sha_hex(lock_json.as_bytes()),
            "snapshot_key": format!("node_modules-{}-0123456789abcdef", sha_hex(lock_json.as_bytes())),
            "tree_digest": "a".repeat(64),
            "tree_stat_signature": "b".repeat(64)
        }))
        .unwrap(),
    )
    .unwrap();
    let forged_fp = tree_fingerprint_with_snapshot_store(&repo, Some(&store_root)).unwrap();
    assert!(
        !forged_fp.ignored.contains_key("node_modules"),
        "forged worktree JSON must never produce a snap entry: {:?}",
        forged_fp.ignored
    );
    assert!(forged_fp.hashed_files > 0);
    fs::remove_dir_all(&nm_dir).unwrap();

    // Capture a clean snapshot for the 4 tamper checks.
    let src_nm = root.join("seed/node_modules");
    seed_node_modules(&src_nm, &lock_json, 5);
    let nm_key = xcloom_frameworks::DepSnapshotKey::for_node_modules(
        &repo.join("package-lock.json"),
        "node22",
    )
    .unwrap();
    let cap = store
        .capture_snapshot(&nm_key, &repo.join("package-lock.json"), &src_nm)
        .unwrap();

    let restore_clean = || {
        store
            .restore_snapshot(&nm_key, &repo, &repo.join("node_modules"))
            .unwrap()
            .expect("clean restore");
        let fp = tree_fingerprint_with_snapshot_store(&repo, Some(&store_root)).unwrap();
        assert_eq!(
            fp.ignored.get("node_modules").map(String::as_str),
            Some(format!("snap:node_modules:{}", cap.tree_digest).as_str())
        );
        assert_eq!(fp.hashed_files, 0);
    };

    // Bypass 1: same-length overwrite + restored mtime.
    restore_clean();
    let target_file = repo.join("node_modules/pkg-a/index.js");
    let orig_mtime = fs::metadata(&target_file).unwrap().modified().unwrap();
    let orig_len = fs::metadata(&target_file).unwrap().len();
    let tampered = "module.exports = 'zzzz';\n";
    assert_eq!(tampered.len() as u64, orig_len);
    fs::write(&target_file, tampered).unwrap();
    fs::File::options()
        .write(true)
        .open(&target_file)
        .unwrap()
        .set_modified(orig_mtime)
        .unwrap();
    let fp1 = tree_fingerprint_with_snapshot_store(&repo, Some(&store_root)).unwrap();
    assert!(
        !fp1.ignored.contains_key("node_modules"),
        "same-length overwrite + restored mtime must invalidate stamp"
    );
    assert!(fp1.hashed_files > 0);

    // Bypass 2: chmod 0777 (mode change only).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        restore_clean();
        let mut perms = fs::metadata(&target_file).unwrap().permissions();
        perms.set_mode(0o777);
        fs::set_permissions(&target_file, perms).unwrap();
        let fp2 = tree_fingerprint_with_snapshot_store(&repo, Some(&store_root)).unwrap();
        assert!(
            !fp2.ignored.contains_key("node_modules"),
            "chmod 0777 must invalidate stamp"
        );
        assert!(fp2.hashed_files > 0);
    }

    // Bypass 3: atomic rename (identical bytes + restored mtime, new inode).
    restore_clean();
    let orig_bytes = fs::read(&target_file).unwrap();
    let orig_mtime = fs::metadata(&target_file).unwrap().modified().unwrap();
    let tmp_swap = repo.join("node_modules/pkg-a/.index.js.swap");
    fs::write(&tmp_swap, &orig_bytes).unwrap();
    fs::File::options()
        .write(true)
        .open(&tmp_swap)
        .unwrap()
        .set_modified(orig_mtime)
        .unwrap();
    fs::rename(&tmp_swap, &target_file).unwrap();
    let fp3 = tree_fingerprint_with_snapshot_store(&repo, Some(&store_root)).unwrap();
    assert!(
        !fp3.ignored.contains_key("node_modules"),
        "atomic rename must invalidate stamp"
    );
    assert!(fp3.hashed_files > 0);

    // Bypass 4: changed lockfile.
    restore_clean();
    fs::write(repo.join("package-lock.json"), npm_lock_json("2.0.1")).unwrap();
    let fp4 = tree_fingerprint_with_snapshot_store(&repo, Some(&store_root)).unwrap();
    assert!(
        !fp4.ignored.contains_key("node_modules"),
        "changed lockfile must invalidate stamp"
    );
    assert!(fp4.hashed_files > 0);
}

#[test]
fn config_digest_invalidates_when_framework_tool_binary_changes_at_same_path() {
    let td = tempfile::tempdir().unwrap();
    let tools_dir = td.path().join("tools");
    let node_bin = tools_dir.join("bin/node");
    let pod_bin = tools_dir.join("bin/pod");
    let flutter_root = tools_dir.join("flutter");
    let java_home = tools_dir.join("jdk");

    fs::create_dir_all(node_bin.parent().unwrap()).unwrap();
    fs::create_dir_all(flutter_root.join("bin")).unwrap();
    fs::create_dir_all(java_home.join("bin")).unwrap();

    fs::write(&node_bin, "#!/bin/sh\necho v22.01.0\n").unwrap();
    fs::write(&pod_bin, "#!/bin/sh\necho 1.15.0\n").unwrap();
    fs::write(flutter_root.join("bin/flutter"), "#!/bin/sh\necho 3.24.0\n").unwrap();
    fs::write(flutter_root.join("version"), "3.24.0\n").unwrap();
    fs::write(java_home.join("bin/java"), "#!/bin/sh\necho 21.0.1\n").unwrap();
    fs::write(java_home.join("release"), "JAVA_VERSION=\"21.0.1\"\n").unwrap();

    let cmd = vec!["/usr/bin/xcodebuild".to_string(), "build".to_string()];
    let wt = Path::new("/w/one");
    let dd = Path::new("/c/dd/one");
    let cache = Path::new("/c");

    let mut env: HashMap<String, String> = HashMap::new();
    env.insert(
        "NODE_BINARY".into(),
        node_bin.to_string_lossy().into_owned(),
    );
    env.insert("POD_BINARY".into(), pod_bin.to_string_lossy().into_owned());
    env.insert(
        "FLUTTER_ROOT".into(),
        flutter_root.to_string_lossy().into_owned(),
    );
    env.insert("JAVA_HOME".into(), java_home.to_string_lossy().into_owned());

    let base_digest = config_digest(&identity(&cmd, &env, wt, dd, cache));
    let base_tools_digest = framework_tool_identities_digest(&env);
    assert_eq!(
        base_digest,
        config_digest(&identity(&cmd, &env, wt, dd, cache))
    );

    // 1. Overwrite NODE_BINARY at the EXACT SAME path with same-length bytes AND restored mtime!
    let orig_mtime = fs::metadata(&node_bin).unwrap().modified().unwrap();
    fs::write(&node_bin, "#!/bin/sh\necho v22.02.0\n").unwrap();
    fs::File::options()
        .write(true)
        .open(&node_bin)
        .unwrap()
        .set_modified(orig_mtime)
        .unwrap();
    let after_node = config_digest(&identity(&cmd, &env, wt, dd, cache));
    assert_ne!(
        base_digest, after_node,
        "modifying NODE_BINARY bytes at the same path must invalidate config_digest"
    );
    assert_ne!(base_tools_digest, framework_tool_identities_digest(&env));

    // 2. Upgrade POD_BINARY at the same path.
    fs::write(&pod_bin, "#!/bin/sh\necho 1.16.2\n").unwrap();
    let after_pod = config_digest(&identity(&cmd, &env, wt, dd, cache));
    assert_ne!(after_node, after_pod);

    // 3. Upgrade FLUTTER_ROOT version at the same path.
    fs::write(flutter_root.join("version"), "3.27.0\n").unwrap();
    let after_flutter = config_digest(&identity(&cmd, &env, wt, dd, cache));
    assert_ne!(after_pod, after_flutter);

    // 4. Upgrade JAVA_HOME release at the same path.
    fs::write(java_home.join("release"), "JAVA_VERSION=\"21.0.5\"\n").unwrap();
    let after_java = config_digest(&identity(&cmd, &env, wt, dd, cache));
    assert_ne!(after_flutter, after_java);
}

#[test]
fn prefetched_tree_used_for_try_reuse_and_freshly_rechecked_after_real_build() {
    let (td, a, _b) = repo_with_two_worktrees();
    let _gate = crate::worktree_cache::CHILD_PROCESS_GATE
        .read()
        .unwrap_or_else(|e| e.into_inner());
    let cache = td.path().join("cache");
    let dd_a = cache.join("dd/a");
    let env = HashMap::new();
    let sub = "Debug-iphonesimulator";
    let cmd: Vec<String> = vec!["xcodebuild".into()];
    let id_a = identity(&cmd, &env, &a, &dd_a, &cache);

    let prefetched =
        tree_fingerprint_with_snapshot_store(&a, Some(&dep_snapshot_store_root(&cache))).unwrap();
    let mut s = ReuseSession::with_enabled(&a, &dd_a, &cache, sub, true);
    s.set_prefetched_tree(Some(prefetched));
    assert!(s.try_reuse(&id_a).is_none());
    assert_eq!(s.json()["state"], "miss");
    assert!(
        s.prefetched_tree.is_none(),
        "prefetched_tree must be consumed once in try_reuse"
    );

    // Mutate tree during the build: after_real_build must re-walk freshly and refuse to store.
    s.before_real_build();
    fake_real_build(&dd_a, sub, "bin");
    fs::write(a.join("Sources/App.swift"), "let x = 99\n").unwrap();
    s.after_real_build(&id_a, &json!([]), "", true);
    assert_eq!(s.json()["stored"], false);
    assert!(s.json()["not_stored_reason"]
        .as_str()
        .unwrap()
        .contains("changed while the build ran"));
}

#[test]
fn v2_dep_snapshot_keys_work_with_product_reuse_and_invalidate_on_patches_or_scripts() {
    let td = TempDir::new().unwrap();
    let _gate = crate::worktree_cache::CHILD_PROCESS_GATE
        .read()
        .unwrap_or_else(|e| e.into_inner());
    let repo = td.path().join("rn-repo");
    fs::create_dir_all(repo.join("ios")).unwrap();
    fs::create_dir_all(repo.join("patches")).unwrap();
    fs::write(repo.join(".gitignore"), "node_modules/\nios/Pods/\n").unwrap();
    fs::write(
        repo.join("package.json"),
        r#"{"name":"rn","scripts":{"postinstall":"patch-package"},"dependencies":{"react":"19.0.0","react-native":"0.79.0"}}"#,
    )
    .unwrap();
    fs::write(repo.join("pnpm-lock.yaml"), "lockfileVersion: '9.0'\n").unwrap();
    fs::write(repo.join("ios/Podfile"), "platform :ios, '18.0'\n").unwrap();
    fs::write(repo.join("ios/Podfile.lock"), "PODS:\n  - React (0.79.0)\n").unwrap();
    fs::write(repo.join("patches/rn.patch"), "+v1\n").unwrap();

    run_git(&repo, &["init", "-q", "-b", "main"]);
    configure_fast_git_repo(&repo);
    run_git(&repo, &["add", "-A"]);
    run_git(
        &repo,
        &[
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "commit",
            "-q",
            "-m",
            "init",
        ],
    );

    let tools_dir = td.path().join("tools/bin");
    fs::create_dir_all(&tools_dir).unwrap();
    let node_bin = tools_dir.join("node");
    xcloom_test_support::write_cached_stub_script(&node_bin, "#!/bin/sh\necho v22.3.0\n");
    let det = xcloom_frameworks::detect_project(&repo).unwrap();
    let mut cfg =
        xcloom_frameworks::EnvResolverConfig::hermetic(td.path().join("home"), BTreeMap::new());
    cfg.node_override = Some(node_bin);
    let env = xcloom_frameworks::resolve_build_env(&det, &cfg);
    let keys = xcloom_frameworks::compute_project_snapshot_keys(&det, &env).unwrap();
    let nm_key = keys.node_modules.expect("node_modules v2 key");
    let pods_key = keys.pods.expect("pods v2 key");

    let store_root = dep_snapshot_store_root(&td.path().join("cache"));
    let store = xcloom_frameworks::DepSnapshotStore::open(&store_root).unwrap();
    let src_nm = td.path().join("src-nm");
    fs::create_dir_all(src_nm.join("react")).unwrap();
    fs::create_dir_all(src_nm.join(".pnpm")).unwrap();
    fs::write(src_nm.join("react/index.js"), "module.exports = 1;\n").unwrap();
    fs::write(src_nm.join(".pnpm/lock.yaml"), "lockfileVersion: '9.0'\n").unwrap();
    let src_pods = td.path().join("src-pods");
    fs::create_dir_all(src_pods.join("React")).unwrap();
    fs::write(src_pods.join("React/React.h"), "// ok\n").unwrap();
    fs::write(
        src_pods.join("Manifest.lock"),
        "PODS:\n  - React (0.79.0)\n",
    )
    .unwrap();

    let nm_cap = store
        .capture_snapshot(&nm_key, &repo.join("pnpm-lock.yaml"), &src_nm)
        .unwrap();
    let pods_cap = store
        .capture_snapshot(&pods_key, &repo.join("ios/Podfile.lock"), &src_pods)
        .unwrap();
    store
        .restore_snapshot(&nm_key, &repo, &repo.join("node_modules"))
        .unwrap()
        .expect("nm hit");
    store
        .restore_snapshot(&pods_key, &repo, &repo.join("ios/Pods"))
        .unwrap()
        .expect("pods hit");

    let fp_base = tree_fingerprint_with_snapshot_store(&repo, Some(&store_root)).unwrap();
    assert_eq!(
        fp_base.ignored.get("node_modules").map(String::as_str),
        Some(format!("snap:node_modules:{}", nm_cap.tree_digest).as_str())
    );
    assert_eq!(
        fp_base.ignored.get("ios/Pods").map(String::as_str),
        Some(format!("snap:pods:{}", pods_cap.tree_digest).as_str())
    );

    // Editing patches/ or package.json scripts invalidates tree_fingerprint base!
    fs::write(repo.join("patches/rn.patch"), "+v2\n").unwrap();
    let fp_patch = tree_fingerprint_with_snapshot_store(&repo, Some(&store_root)).unwrap();
    assert_ne!(fp_base.base, fp_patch.base);

    fs::write(
        repo.join("package.json"),
        r#"{"name":"rn","scripts":{"postinstall":"patch-package && echo 1"},"dependencies":{"react":"19.0.0","react-native":"0.79.0"}}"#,
    )
    .unwrap();
    let fp_scripts = tree_fingerprint_with_snapshot_store(&repo, Some(&store_root)).unwrap();
    assert_ne!(fp_patch.base, fp_scripts.base);
}
