use super::*;
use tempfile::TempDir;

/// Runs git in `dir` with no global or system config, failing the test on a non-zero exit.
pub(crate) fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args([
            "-c",
            "core.fsync=none",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "tag.gpgsign=false",
            "-c",
            "gc.auto=0",
            "-c",
            "init.defaultBranch=main",
        ])
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn empty_git_template() -> &'static [(PathBuf, Vec<u8>)] {
    static EMPTY_GIT: std::sync::OnceLock<Vec<(PathBuf, Vec<u8>)>> = std::sync::OnceLock::new();
    EMPTY_GIT
        .get_or_init(|| {
            let td = tempfile::tempdir().unwrap();
            let repo = td.path().join("repo");
            fs::create_dir_all(&repo).unwrap();
            git(&repo, &["init", "-q"]);
            // A detached maintenance process can leave a lock between two dry-run snapshots.
            git(&repo, &["config", "maintenance.auto", "false"]);
            git(&repo, &["config", "gc.auto", "0"]);
            let _ = fs::remove_dir_all(repo.join(".git/hooks"));
            let mut entries = Vec::new();
            snapshot_repo_tree(&repo, &repo.join(".git"), &mut entries);
            entries
        })
        .as_slice()
}

/// Materialize a fresh Git directory. Only the empty template is shared across tests.
pub(crate) fn init_git_repo(repo: &Path) {
    fs::create_dir_all(repo.join(".git/objects/info")).unwrap();
    fs::create_dir_all(repo.join(".git/objects/pack")).unwrap();
    fs::create_dir_all(repo.join(".git/refs/heads")).unwrap();
    fs::create_dir_all(repo.join(".git/refs/tags")).unwrap();
    for (rel, bytes) in empty_git_template() {
        let dst = repo.join(rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&dst, bytes).unwrap();
    }
}

/// A git repository at `<tmp>/repo` with `files` committed as one commit, plus a `.gitignore`
/// listing `.build/` and `DerivedData/`. Returns the temp dir, the repo path and `HEAD`.
pub(crate) fn committed_repo(files: &[(&str, &str)]) -> (TempDir, PathBuf, String) {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    init_git_repo(&repo);
    fs::write(repo.join(".gitignore"), ".build/\nDerivedData/\n").unwrap();
    for (rel, body) in files {
        let p = repo.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, body).unwrap();
    }
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-q", "-m", "init"]);
    let head = fs::read_to_string(repo.join(".git/refs/heads/main"))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| git(&repo, &["rev-parse", "HEAD"]));
    (td, repo, head)
}

fn snapshot_repo_tree(base: &Path, cur: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
    for ent in fs::read_dir(cur).unwrap().flatten() {
        let p = ent.path();
        let meta = fs::symlink_metadata(&p).unwrap();
        if meta.is_dir() {
            snapshot_repo_tree(base, &p, out);
        } else if meta.is_file() {
            let rel = p.strip_prefix(base).unwrap().to_path_buf();
            out.push((rel, fs::read(&p).unwrap()));
        }
    }
}

fn app_repo() -> (TempDir, PathBuf, String) {
    type RepoSnapshot = (Vec<(PathBuf, Vec<u8>)>, String);
    static TEMPLATE: std::sync::OnceLock<RepoSnapshot> = std::sync::OnceLock::new();
    let (files, head) = TEMPLATE.get_or_init(|| {
        let (_td, repo, head) = committed_repo(&[
            ("Sources/App.swift", "struct App {}\n"),
            ("Sources/Model.swift", "struct Model {}\n"),
        ]);
        let mut entries = Vec::new();
        snapshot_repo_tree(&repo, &repo, &mut entries);
        (entries, head)
    });
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    for (rel, bytes) in files {
        let dst = repo.join(rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&dst, bytes).unwrap();
    }
    (td, repo, head.clone())
}

/// The error code and message of a refused scan.
fn refusal(res: Result<ScannedRepoManifest>) -> (String, String) {
    let err = res.expect_err("scan must be refused");
    (
        crate::output::error_code(&err).to_string(),
        format!("{err:#}"),
    )
}

fn scan(repo: &Path, git_ref: &str, allow_dirty: bool) -> Result<ScannedRepoManifest> {
    scan_repo_manifest_with_sync_hints(repo, git_ref, allow_dirty, None)
}

#[test]
fn clean_head_is_recorded_under_its_bare_commit() {
    let (_td, repo, head) = app_repo();
    let scanned = scan(&repo, "HEAD", false).unwrap();
    assert_eq!(scanned.effective_ref, head[..12]);
    let paths: Vec<&str> = scanned.manifest.iter().map(|m| m.path.as_str()).collect();
    assert_eq!(
        paths,
        [".gitignore", "Sources/App.swift", "Sources/Model.swift"]
    );
}

#[test]
fn modified_tracked_file_is_refused_instead_of_uploaded_under_head() {
    let (_td, repo, _head) = app_repo();
    fs::write(
        repo.join("Sources/App.swift"),
        "struct App { var wip = 1 }\n",
    )
    .unwrap();
    let (code, msg) = refusal(scan(&repo, "HEAD", false));
    assert_eq!(code, "dirty_working_tree");
    assert!(msg.contains("modified: Sources/App.swift"), "{msg}");
    assert!(msg.contains("--dirty"), "{msg}");
}

#[test]
fn staged_and_deleted_tracked_files_are_refused() {
    let (_td, repo, _head) = app_repo();
    fs::write(
        repo.join("Sources/App.swift"),
        "struct App { var staged = 1 }\n",
    )
    .unwrap();
    git(&repo, &["add", "Sources/App.swift"]);
    let (code, msg) = refusal(scan(&repo, "HEAD", false));
    assert_eq!(code, "dirty_working_tree");
    assert!(msg.contains("staged: Sources/App.swift"), "{msg}");

    git(&repo, &["reset", "-q", "--hard"]);
    scan(&repo, "HEAD", false).expect("clean again after reset");
    fs::remove_file(repo.join("Sources/Model.swift")).unwrap();
    let (code, msg) = refusal(scan(&repo, "HEAD", false));
    assert_eq!(code, "dirty_working_tree");
    assert!(msg.contains("deleted: Sources/Model.swift"), "{msg}");
}

#[test]
fn untracked_files_are_refused_but_ignored_and_tool_owned_paths_are_not() {
    let (_td, repo, head) = app_repo();
    for rel in [
        ".build/debug/App.o",
        "DerivedData/Logs/build.log",
        ".xcloom/last-sync.json",
        ".DS_Store",
        "Sources/.DS_Store",
        "App.xcodeproj/xcuserdata/me.xcuserdatad/xcschemes/x.plist",
    ] {
        let p = repo.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, "noise").unwrap();
    }
    let scanned = scan(&repo, "HEAD", false).expect("build output and tool state never block");
    assert_eq!(scanned.effective_ref, head[..12]);

    fs::write(repo.join("Sources/New.swift"), "struct New {}\n").unwrap();
    let (code, msg) = refusal(scan(&repo, "HEAD", false));
    assert_eq!(code, "dirty_working_tree");
    assert!(msg.contains("untracked: Sources/New.swift"), "{msg}");
    assert!(
        !msg.contains("DerivedData") && !msg.contains(".xcloom"),
        "{msg}"
    );
}

#[test]
fn files_hidden_from_git_status_are_refused() {
    let (_td, repo, _head) = app_repo();
    git(
        &repo,
        &["update-index", "--assume-unchanged", "Sources/App.swift"],
    );
    fs::write(
        repo.join("Sources/App.swift"),
        "struct App { var hidden = 1 }\n",
    )
    .unwrap();
    assert!(git(&repo, &["status", "--porcelain"]).is_empty());
    let (code, msg) = refusal(scan(&repo, "HEAD", false));
    assert_eq!(code, "dirty_working_tree");
    assert!(msg.contains("assume-unchanged: Sources/App.swift"), "{msg}");

    git(
        &repo,
        &["update-index", "--no-assume-unchanged", "Sources/App.swift"],
    );
    git(&repo, &["checkout", "-q", "--", "Sources/App.swift"]);
    git(
        &repo,
        &["update-index", "--skip-worktree", "Sources/Model.swift"],
    );
    fs::remove_file(repo.join("Sources/Model.swift")).unwrap();
    let (code, msg) = refusal(scan(&repo, "HEAD", false));
    assert_eq!(code, "dirty_working_tree");
    assert!(msg.contains("skip-worktree: Sources/Model.swift"), "{msg}");
}

#[test]
fn dirty_flag_reads_the_working_tree_and_never_records_a_bare_commit() {
    let (_td, repo, head) = app_repo();
    let clean = scan(&repo, "HEAD", true).unwrap();
    assert!(
        clean
            .effective_ref
            .starts_with(&format!("{}-dirty-", &head[..9])),
        "--dirty always says the working tree was read unchecked: {}",
        clean.effective_ref
    );

    fs::write(
        repo.join("Sources/App.swift"),
        "struct App { var wip = 1 }\n",
    )
    .unwrap();
    fs::write(repo.join("Sources/New.swift"), "struct New {}\n").unwrap();
    let dirty = scan(&repo, "HEAD", true).unwrap();
    assert!(dirty
        .effective_ref
        .starts_with(&format!("{}-dirty-", &head[..9])));
    assert_ne!(
        dirty.effective_ref, clean.effective_ref,
        "tree hash follows content"
    );
    assert!(dirty.manifest.iter().any(|m| m.path == "Sources/New.swift"));
    let app = &dirty.files["Sources/App.swift"].entry;
    assert_eq!(
        app.sha256,
        hex::encode(Sha256::digest(b"struct App { var wip = 1 }\n"))
    );
}

#[test]
fn ref_other_than_head_is_refused_with_or_without_dirty() {
    let (_td, repo, first) = app_repo();
    fs::write(
        repo.join("Sources/App.swift"),
        "struct App { var v2 = 1 }\n",
    )
    .unwrap();
    git(&repo, &["commit", "-q", "-am", "v2"]);
    let head = git(&repo, &["rev-parse", "HEAD"]);
    git(&repo, &["tag", "-a", "-m", "release", "v2"]);

    for allow_dirty in [false, true] {
        let (code, msg) = refusal(scan(&repo, &first, allow_dirty));
        assert_eq!(code, "ref_not_checked_out");
        assert!(msg.contains("git worktree add"), "{msg}");
    }
    let (code, _) = refusal(scan(&repo, "no-such-branch", false));
    assert_eq!(code, "ref_not_checked_out");
    let (code, _) = refusal(scan(&repo, "--output=/tmp/x", false));
    assert_eq!(code, "ref_not_checked_out");

    // Names for the checked-out commit, including an annotated tag, record HEAD itself.
    for name in ["main", "v2", head.as_str()] {
        assert_eq!(scan(&repo, name, false).unwrap().effective_ref, head[..12]);
    }
}

#[test]
fn monorepo_subdirectory_checks_what_it_uploads_and_local_scope_checks_the_work_tree() {
    let (_td, root, head) = committed_repo(&[
        ("apps/ios/Sources/App.swift", "struct App {}\n"),
        ("apps/web/index.js", "export {}\n"),
        (
            "packages/Core/Package.swift",
            "// swift-tools-version: 5.9\n",
        ),
    ]);
    let ios = root.join("apps/ios");
    fs::write(root.join("apps/web/index.js"), "export const wip = 1\n").unwrap();
    fs::create_dir_all(root.join("apps/web/.xcloom")).unwrap();
    fs::write(root.join("apps/web/.xcloom/state.json"), "{}").unwrap();

    let scanned = scan(&ios, "HEAD", false).expect("a sibling app's edits are not uploaded");
    assert_eq!(scanned.effective_ref, head[..12]);
    let paths: Vec<&str> = scanned.manifest.iter().map(|m| m.path.as_str()).collect();
    assert_eq!(paths, ["Sources/App.swift"]);

    // A local release also reads `../` packages, so the whole work tree must be clean.
    let err = resolve_source_commit(&ios, "HEAD", false, SourceScope::WorkTree).unwrap_err();
    assert_eq!(crate::output::error_code(&err), "dirty_working_tree");
    let msg = format!("{err:#}");
    assert!(msg.contains("modified: apps/web/index.js"), "{msg}");
    assert!(!msg.contains(".xcloom"), "{msg}");
    assert!(msg.contains("relative to the git root"), "{msg}");

    git(&root, &["checkout", "-q", "--", "apps/web/index.js"]);
    fs::write(root.join("packages/Core/Package.swift"), "// local edit\n").unwrap();
    assert!(resolve_source_commit(&ios, "HEAD", false, SourceScope::WorkTree).is_err());
    assert_eq!(
        resolve_source_commit(&ios, "HEAD", false, SourceScope::RepoDir)
            .unwrap()
            .as_deref(),
        Some(head.as_str())
    );

    fs::write(
        ios.join("Sources/App.swift"),
        "struct App { var wip = 1 }\n",
    )
    .unwrap();
    let (code, msg) = refusal(scan(&ios, "HEAD", false));
    assert_eq!(code, "dirty_working_tree");
    assert!(
        msg.contains("modified: apps/ios/Sources/App.swift"),
        "{msg}"
    );
    assert!(!msg.contains("packages/Core"), "{msg}");
}

#[test]
fn directories_without_a_commit_get_content_refs_and_no_check() {
    // Gitless folder.
    let td = tempfile::tempdir().unwrap();
    fs::write(td.path().join("App.swift"), "struct App {}\n").unwrap();
    let gitless = scan(td.path(), "HEAD", false).unwrap();
    assert!(
        gitless.effective_ref.starts_with("tree-"),
        "{}",
        gitless.effective_ref
    );
    assert_eq!(
        resolve_source_commit(td.path(), "HEAD", false, SourceScope::WorkTree).unwrap(),
        None
    );

    // A repository with no commit yet.
    let unborn = td.path().join("unborn");
    fs::create_dir_all(&unborn).unwrap();
    git(&unborn, &["init", "-q"]);
    fs::write(unborn.join("App.swift"), "struct App {}\n").unwrap();
    assert!(scan(&unborn, "HEAD", false)
        .unwrap()
        .effective_ref
        .starts_with("tree-"));

    // A folder the enclosing repository does not track (a home directory kept in git).
    let (_td2, root, _head) = committed_repo(&[("README.md", "dotfiles\n")]);
    let app = root.join("Projects/App");
    fs::create_dir_all(&app).unwrap();
    fs::write(app.join("App.swift"), "struct App {}\n").unwrap();
    let untracked = scan(&app, "HEAD", false).unwrap();
    assert!(untracked.effective_ref.starts_with("tree-"));
    assert_eq!(untracked.manifest.len(), 1);
}

#[test]
fn dirty_error_names_five_paths_and_counts_the_rest() {
    let (_td, repo, _head) = app_repo();
    for i in 0..7 {
        fs::write(repo.join(format!("Sources/New{i}.swift")), "struct N {}\n").unwrap();
    }
    let (_, msg) = refusal(scan(&repo, "HEAD", false));
    assert_eq!(msg.matches("untracked: ").count(), 5, "{msg}");
    assert!(
        msg.contains("in 7 path(s)") && msg.contains("... and 2 more"),
        "{msg}"
    );
}

#[test]
fn porcelain_and_hidden_entry_parsing() {
    let status = b"R  new.swift\0old.swift\0?? u.txt\0 M m.swift\0M  s.swift\0 D d.swift\0A  a.swift\0UU c.swift\0";
    assert_eq!(
        parse_porcelain_status(status),
        [
            ("renamed", "old.swift".to_string()),
            ("renamed", "new.swift".to_string()),
            ("untracked", "u.txt".to_string()),
            ("modified", "m.swift".to_string()),
            ("staged", "s.swift".to_string()),
            ("deleted", "d.swift".to_string()),
            ("added", "a.swift".to_string()),
            ("unmerged", "c.swift".to_string()),
        ]
    );
    let ls = b"H a.swift\0S sparse/b.swift\0h c.swift\0M d.swift\0";
    assert_eq!(
        parse_hidden_index_entries(ls),
        [
            ("skip-worktree", "sparse/b.swift".to_string()),
            ("assume-unchanged", "c.swift".to_string()),
        ]
    );
}

#[test]
fn dirty_path_exclusions_follow_the_upload_rule_inside_repo_and_any_depth_outside() {
    let p = "apps/ios/";
    assert!(is_excluded_dirty_path(
        "apps/ios/.xcloom/last-sync.json",
        p,
        false
    ));
    assert!(is_excluded_dirty_path(
        "apps/ios/Sub/DerivedData/x",
        p,
        false
    ));
    assert!(
        !is_excluded_dirty_path("apps/ios/Sub/.xcloom/x", p, false),
        "uploaded"
    );
    assert!(!is_excluded_dirty_path("apps/ios/App.swift", p, false));
    assert!(is_excluded_dirty_path("apps/web/.xcloom/x", p, false));
    assert!(is_excluded_dirty_path("apps/web/node_modules/", p, false));
    assert!(!is_excluded_dirty_path("apps/web/index.js", p, false));
    assert!(is_excluded_dirty_path(
        "App.xcodeproj/project.pbxproj",
        "",
        true
    ));
    assert!(!is_excluded_dirty_path(
        "App.xcodeproj/project.pbxproj",
        "",
        false
    ));
}

#[test]
fn retains_deep_refs_and_worktrees_while_excluding_claude_worktrees_and_xcuserstate() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    fs::create_dir_all(root.join("Sources/Git/refs")).unwrap();
    fs::create_dir_all(root.join("Sources/Git/worktrees")).unwrap();
    fs::create_dir_all(root.join(".claude/worktrees/wt-1")).unwrap();
    fs::create_dir_all(root.join("App.xcodeproj/project.xcworkspace/xcuserdata/dev.xcuserdatad"))
        .unwrap();
    fs::create_dir_all(root.join("refs")).unwrap();

    fs::write(
        root.join("Sources/Git/refs/TagRef.swift"),
        b"struct TagRef {}\n",
    )
    .unwrap();
    fs::write(
        root.join("Sources/Git/worktrees/Worktree.swift"),
        b"struct Worktree {}\n",
    )
    .unwrap();
    fs::write(root.join(".claude/worktrees/wt-1/Leak.swift"), b"leak\n").unwrap();
    fs::write(
        root.join("App.xcodeproj/project.xcworkspace/xcuserdata/dev.xcuserdatad/UserInterfaceState.xcuserstate"),
        b"state",
    )
    .unwrap();
    fs::write(root.join("Loose.xcuserstate"), b"state").unwrap();
    fs::write(root.join("refs/ignored.txt"), b"ignored\n").unwrap();
    fs::write(root.join(".gitignore"), b"/refs/\n").unwrap();

    let (_ref_id, manifest, _) = scan_repo_manifest(root, "HEAD", true).unwrap();
    let paths: Vec<&str> = manifest.iter().map(|m| m.path.as_str()).collect();

    assert!(
        paths.contains(&"Sources/Git/refs/TagRef.swift"),
        "missing deep refs: {paths:?}"
    );
    assert!(
        paths.contains(&"Sources/Git/worktrees/Worktree.swift"),
        "missing deep worktrees: {paths:?}"
    );
    assert!(!paths.iter().any(|p| p.contains(".claude/worktrees")));
    assert!(!paths.iter().any(|p| p.ends_with(".xcuserstate")));
    assert!(!paths.iter().any(|p| p == &"refs/ignored.txt"));
}

#[test]
fn retains_xcodeproj_alongside_project_yml_when_no_project_generator_configured() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    fs::create_dir_all(root.join("Demo.xcodeproj")).unwrap();
    fs::write(root.join("project.yml"), b"name: Demo\n").unwrap();
    fs::write(
        root.join("Demo.xcodeproj/project.pbxproj"),
        b"// !$*UTF8*$!\n",
    )
    .unwrap();

    let (_ref_id, manifest, _) = scan_repo_manifest(root, "HEAD", true).unwrap();
    let paths: Vec<&str> = manifest.iter().map(|m| m.path.as_str()).collect();
    assert!(
        paths.contains(&"Demo.xcodeproj/project.pbxproj"),
        "must keep .xcodeproj when project_generator is not configured: {paths:?}"
    );

    // When `.xcloom.json` explicitly enables `project_generator`, skip generated `.xcodeproj`.
    fs::write(
        root.join(".xcloom.json"),
        b"{\"project_generator\":\"xcodegen generate\"}\n",
    )
    .unwrap();
    let (_ref_id2, manifest2, _) = scan_repo_manifest(root, "HEAD", true).unwrap();
    let paths2: Vec<&str> = manifest2.iter().map(|m| m.path.as_str()).collect();
    assert!(
        !paths2.iter().any(|p| p.contains("Demo.xcodeproj")),
        "must skip .xcodeproj when project_generator is configured: {paths2:?}"
    );
}

#[test]
fn hash_cache_atomic_tmp_paths_are_unique_and_replace_target_cleanly() {
    let td = tempfile::tempdir().unwrap();
    let target = td.path().join("file-hashes-v3.json");
    let t1 = atomic_hash_cache_tmp_path(&target);
    let t2 = atomic_hash_cache_tmp_path(&target);
    assert_ne!(t1, t2, "consecutive atomic tmp paths must be unique");
    assert!(
        t1.file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.contains(&std::process::id().to_string()) && n.ends_with(".tmp")),
        "tmp path must include PID and .tmp suffix: {}",
        t1.display()
    );

    let mut map = HashMap::new();
    map.insert(
        "a.swift".to_string(),
        CachedFileHash {
            mtime_ns: 123,
            size: 4,
            sha256: "deadbeef".to_string(),
        },
    );
    write_hash_cache_atomic(&target, &map);
    assert!(target.is_file());
    let left_tmps: Vec<_> = fs::read_dir(td.path())
        .unwrap()
        .flatten()
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("tmp"))
        .collect();
    assert!(left_tmps.is_empty(), "no stray .tmp files should remain");
}

#[test]
fn bare_repositories_and_git_dirs_are_not_work_trees() {
    let (td, repo, _head) = app_repo();
    let bare = td.path().join("bare.git");
    git(td.path(), &["clone", "-q", "--bare", "repo", "bare.git"]);
    for dir in [bare.as_path(), &repo.join(".git")] {
        assert_eq!(
            resolve_source_commit(dir, "HEAD", false, SourceScope::WorkTree).unwrap(),
            None,
            "{}",
            dir.display()
        );
        assert!(scan(dir, "HEAD", false)
            .unwrap()
            .effective_ref
            .starts_with("tree-"));
    }
}

/// A monorepo whose app lives in `apps/ios` and uses `packages/Core` through a `../` path.
fn monorepo() -> (TempDir, PathBuf, PathBuf, String) {
    let (td, root, head) = committed_repo(&[
        ("apps/ios/Sources/App.swift", "struct App {}\n"),
        (
            "packages/Core/Package.swift",
            "// swift-tools-version: 5.9\n",
        ),
        (
            "packages/Core/Sources/Core.swift",
            "public struct Core {}\n",
        ),
    ]);
    let ios = root.join("apps/ios");
    (td, root, ios, head)
}

fn local_release_check(ios: &Path) -> Result<Option<String>> {
    resolve_source_commit(ios, "HEAD", false, SourceScope::WorkTree)
}

#[test]
fn local_release_sees_hidden_edits_in_packages_outside_the_repo() {
    let (_td, root, ios, head) = monorepo();
    git(
        &root,
        &[
            "update-index",
            "--assume-unchanged",
            "packages/Core/Package.swift",
        ],
    );
    fs::write(root.join("packages/Core/Package.swift"), "// hidden edit\n").unwrap();
    let msg = format!("{:#}", local_release_check(&ios).unwrap_err());
    assert!(
        msg.contains("assume-unchanged: packages/Core/Package.swift"),
        "{msg}"
    );
    // The upload of `apps/ios` does not contain the package, so a remote build is unaffected.
    assert_eq!(
        resolve_source_commit(&ios, "HEAD", false, SourceScope::RepoDir)
            .unwrap()
            .as_deref(),
        Some(head.as_str())
    );

    git(
        &root,
        &[
            "update-index",
            "--no-assume-unchanged",
            "packages/Core/Package.swift",
        ],
    );
    git(
        &root,
        &["checkout", "-q", "--", "packages/Core/Package.swift"],
    );
    git(
        &root,
        &[
            "update-index",
            "--skip-worktree",
            "packages/Core/Sources/Core.swift",
        ],
    );
    fs::write(
        root.join("packages/Core/Sources/Core.swift"),
        "// on disk\n",
    )
    .unwrap();
    let msg = format!("{:#}", local_release_check(&ios).unwrap_err());
    assert!(
        msg.contains("skip-worktree: packages/Core/Sources/Core.swift"),
        "{msg}"
    );
}

#[test]
fn absent_sparse_checkout_entries_outside_the_repo_do_not_block_a_local_release() {
    let (_td, root, ios, head) = monorepo();
    for rel in [
        "packages/Core/Package.swift",
        "packages/Core/Sources/Core.swift",
    ] {
        git(&root, &["update-index", "--skip-worktree", rel]);
        fs::remove_file(root.join(rel)).unwrap();
    }
    assert_eq!(
        local_release_check(&ios).unwrap().as_deref(),
        Some(head.as_str())
    );
}

#[test]
fn git_metadata_reads_an_empty_ref_as_head_and_never_passes_options_to_git() {
    let (td, repo, _head) = app_repo();
    for r in ["", "  ", "HEAD", "main"] {
        assert_eq!(
            git_metadata(&repo, r, None)["commit_subject"],
            json!("init"),
            "ref {r:?}"
        );
    }
    let out = td.path().join("written-by-git-log.txt");
    let opt = format!("--output={}", out.display());
    assert_eq!(git_metadata(&repo, &opt, None)["commit_subject"], json!(""));
    assert!(!out.exists(), "a `-` ref must never reach git as an option");
}

#[test]
fn subdirectory_names_with_leading_spaces_stay_intact() {
    let (_td, root, head) = committed_repo(&[(" App/Sources/App.swift", "struct App {}\n")]);
    let app = root.join(" App");
    let scanned = scan(&app, "HEAD", false).unwrap();
    assert_eq!(scanned.effective_ref, head[..12]);
    fs::write(
        app.join("Sources/App.swift"),
        "struct App { var wip = 1 }\n",
    )
    .unwrap();
    let (_, msg) = refusal(scan(&app, "HEAD", false));
    assert!(msg.contains("modified:  App/Sources/App.swift"), "{msg}");
}

#[test]
fn work_tree_renames_carry_their_source_path() {
    assert_eq!(
        parse_porcelain_status(b" R new.swift\0old.swift\0 M m.swift\0"),
        [
            ("renamed", "old.swift".to_string()),
            ("renamed", "new.swift".to_string()),
            ("modified", "m.swift".to_string()),
        ]
    );
    let (_td, repo, _head) = app_repo();
    fs::rename(
        repo.join("Sources/Model.swift"),
        repo.join("Sources/Renamed.swift"),
    )
    .unwrap();
    git(&repo, &["add", "-N", "Sources/Renamed.swift"]);
    let (_, msg) = refusal(scan(&repo, "HEAD", false));
    assert!(msg.contains("renamed: Sources/Model.swift"), "{msg}");
    assert!(msg.contains("renamed: Sources/Renamed.swift"), "{msg}");
    assert!(msg.contains("in 2 path(s)"), "{msg}");
}

#[test]
fn names_that_only_resemble_excluded_ones_still_count() {
    let (_td, repo, _head) = app_repo();
    for rel in [
        "Sources/DerivedDataHelper.swift",
        "Sources/My.build.swift",
        ".xcloom.json",
    ] {
        fs::write(repo.join(rel), "x").unwrap();
        let (_, msg) = refusal(scan(&repo, "HEAD", false));
        assert!(msg.contains(&format!("untracked: {rel}")), "{rel}: {msg}");
        fs::remove_file(repo.join(rel)).unwrap();
    }
    for rel in [
        "Sources/DerivedDataHelper.swift",
        "Sources/My.build.swift",
        ".xcloom.json",
    ] {
        assert!(!is_excluded_dirty_path(rel, "", false), "{rel}");
    }
}

#[test]
fn linked_worktrees_detached_heads_and_symlinked_repos_are_checked() {
    let (td, repo, head) = app_repo();
    let linked = td.path().join("linked");
    git(
        &repo,
        &[
            "worktree",
            "add",
            "-q",
            "--detach",
            linked.to_str().unwrap(),
        ],
    );
    assert!(linked.join(".git").is_file());
    assert_eq!(
        scan(&linked, "HEAD", false).unwrap().effective_ref,
        head[..12]
    );
    fs::write(
        linked.join("Sources/App.swift"),
        "struct App { var wip = 1 }\n",
    )
    .unwrap();
    let (code, _) = refusal(scan(&linked, "HEAD", false));
    assert_eq!(code, "dirty_working_tree");

    git(&repo, &["checkout", "-q", "--detach"]);
    assert_eq!(
        scan(&repo, "HEAD", false).unwrap().effective_ref,
        head[..12]
    );
    assert_eq!(
        scan(&repo, "main", false).unwrap().effective_ref,
        head[..12]
    );

    let link = td.path().join("repo-link");
    std::os::unix::fs::symlink(&repo, &link).unwrap();
    assert_eq!(
        scan(&link, "HEAD", false).unwrap().effective_ref,
        head[..12]
    );
    fs::write(repo.join("Sources/New.swift"), "struct New {}\n").unwrap();
    let (_, msg) = refusal(scan(&link, "HEAD", false));
    assert!(msg.contains("untracked: Sources/New.swift"), "{msg}");
}

#[test]
fn unusual_file_names_are_reported_exactly() {
    let odd = "Sources/sp ace é \"q\".swift";
    let moved = "Sources/ré name \"2\".swift";
    let (_td, repo, head) = committed_repo(&[(odd, "struct A {}\n"), ("Sources/b.swift", "b\n")]);
    let scanned = scan(&repo, "HEAD", false).unwrap();
    assert_eq!(scanned.effective_ref, head[..12]);
    assert!(scanned.manifest.iter().any(|m| m.path == odd));

    fs::write(repo.join(odd), "struct A { var staged = 1 }\n").unwrap();
    git(&repo, &["add", odd]);
    fs::write(repo.join(odd), "struct A { var both = 1 }\n").unwrap();
    git(&repo, &["mv", "Sources/b.swift", moved]);
    fs::write(repo.join(moved), "b changed\n").unwrap();
    let status = git(&repo, &["status", "--porcelain=v1"]);
    assert!(status.contains("MM ") && status.contains("RM "), "{status}");
    let (_, msg) = refusal(scan(&repo, "HEAD", false));
    assert!(msg.contains(&format!("modified: {odd}")), "{msg}");
    assert!(msg.contains(&format!("renamed: {moved}")), "{msg}");
    assert!(msg.contains("renamed: Sources/b.swift"), "{msg}");
}
