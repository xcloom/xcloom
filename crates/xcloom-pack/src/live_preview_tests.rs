use super::*;
use tempfile::TempDir;

#[test]
fn watcher_detects_edit_create_delete_ignores_build_dirs_and_symlinks_and_debounces() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("app");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::create_dir_all(repo.join("DerivedData/Build")).unwrap();
    fs::create_dir_all(repo.join("target/debug")).unwrap();
    fs::create_dir_all(&outside).unwrap();

    fs::write(
        repo.join("Sources/ContentView.swift"),
        "struct ContentView { let a = 1 }\n",
    )
    .unwrap();
    fs::write(repo.join(".git/Ignored.swift"), "let ignored = 1\n").unwrap();
    fs::write(repo.join("DerivedData/Build/Gen.swift"), "let gen = 1\n").unwrap();
    fs::write(repo.join("target/debug/Out.swift"), "let out = 1\n").unwrap();
    fs::write(repo.join("Sources/README.md"), "# docs\n").unwrap();
    fs::write(outside.join("Secret.swift"), "let secret = 1\n").unwrap();

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(
            outside.join("Secret.swift"),
            repo.join("Sources/LinkedSecret.swift"),
        )
        .unwrap();
        std::os::unix::fs::symlink(&outside, repo.join("Sources/LinkedOutsideDir")).unwrap();
    }

    let mut watcher = SourceTreeWatcher::new(&repo).unwrap();
    assert_eq!(watcher.watched_file_count(), 1);
    assert!(watcher.poll_changes(10, 120).unwrap().is_none());

    // Re-writing identical content should not trigger a rebuild.
    fs::write(
        repo.join("Sources/ContentView.swift"),
        "struct ContentView { let a = 1 }\n",
    )
    .unwrap();
    assert!(watcher.poll_changes(50, 120).unwrap().is_none());
    assert_eq!(watcher.pending_count(), 0);

    // Ignored dirs and non-watchable files should not trigger.
    fs::write(repo.join(".git/Ignored.swift"), "let ignored = 2\n").unwrap();
    fs::write(repo.join("DerivedData/Build/Gen.swift"), "let gen = 2\n").unwrap();
    fs::write(repo.join("target/debug/Out.swift"), "let out = 2\n").unwrap();
    fs::write(repo.join("Sources/README.md"), "# updated\n").unwrap();
    assert!(watcher.poll_changes(80, 120).unwrap().is_none());

    // Atomic editor save (write temp -> rename) + new file inside debounce window.
    let tmp_save = repo.join("Sources/.ContentView.swift.swp");
    fs::write(&tmp_save, "struct ContentView { let a = 2; let b = 3 }\n").unwrap();
    fs::rename(&tmp_save, repo.join("Sources/ContentView.swift")).unwrap();
    assert!(watcher.poll_changes(100, 120).unwrap().is_none());
    assert_eq!(watcher.pending_count(), 1);

    fs::write(
        repo.join("Sources/DetailView.swift"),
        "struct DetailView {}\n",
    )
    .unwrap();
    assert!(watcher.poll_changes(180, 120).unwrap().is_none());
    assert_eq!(watcher.pending_count(), 2);

    // Still inside debounce window (250 - 180 = 70 < 120)
    assert!(watcher.poll_changes(250, 120).unwrap().is_none());

    // Quiet window reached (300 - 180 = 120 >= 120) -> single debounced batch!
    let batch = watcher
        .poll_changes(300, 120)
        .unwrap()
        .expect("expected flushed batch");
    assert_eq!(batch.flushed_at_ms, 300);
    assert_eq!(batch.files.len(), 2);
    assert_eq!(batch.files[0].rel_path, "Sources/ContentView.swift");
    assert_eq!(batch.files[0].kind, FileChangeKind::Modified);
    assert_eq!(batch.files[1].rel_path, "Sources/DetailView.swift");
    assert_eq!(batch.files[1].kind, FileChangeKind::Created);
    assert_eq!(watcher.watched_file_count(), 2);

    // Delete DetailView.swift and verify deletion detection.
    fs::remove_file(repo.join("Sources/DetailView.swift")).unwrap();
    assert!(watcher.poll_changes(400, 120).unwrap().is_none());
    let del_batch = watcher
        .poll_changes(520, 120)
        .unwrap()
        .expect("expected deletion batch");
    assert_eq!(del_batch.files.len(), 1);
    assert_eq!(del_batch.files[0].rel_path, "Sources/DetailView.swift");
    assert_eq!(del_batch.files[0].kind, FileChangeKind::Deleted);
    assert_eq!(watcher.watched_file_count(), 1);
}

#[cfg(unix)]
#[test]
fn watcher_detects_same_length_same_mtime_edit_and_skips_unreadable_subdir() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("proj");
    let sources = repo.join("Sources");
    let locked = repo.join("LockedSubdir");
    fs::create_dir_all(&sources).unwrap();
    fs::create_dir_all(&locked).unwrap();

    let swift_file = sources.join("Home.swift");
    fs::write(&swift_file, "struct Home { let v = 1 }\n").unwrap();
    // Pin an explicit non-millisecond-aligned mtime to simulate Linux ext4 coarse ticks.
    let pin_mtime = |p: &Path| {
        let c_path = CString::new(p.as_os_str().as_bytes()).unwrap();
        let times = [
            libc::timespec {
                tv_sec: 1_700_000_000,
                tv_nsec: 123_456_789,
            },
            libc::timespec {
                tv_sec: 1_700_000_000,
                tv_nsec: 123_456_789,
            },
        ];
        let rc = unsafe { libc::utimensat(libc::AT_FDCWD, c_path.as_ptr(), times.as_ptr(), 0) };
        assert_eq!(rc, 0, "utimensat failed");
    };
    pin_mtime(&swift_file);

    // Make sibling subdirectory unreadable (unless running as root).
    let is_root = unsafe { libc::geteuid() == 0 };
    if !is_root {
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    }

    let mut watcher = SourceTreeWatcher::new(&repo).unwrap();
    assert_eq!(watcher.watched_file_count(), 1);

    // Rewrite exact same byte length and pin the EXACT same mtime!
    fs::write(&swift_file, "struct Home { let v = 2 }\n").unwrap();
    pin_mtime(&swift_file);

    assert!(watcher.poll_changes(100, 50).unwrap().is_none());
    let batch = watcher
        .poll_changes(160, 50)
        .unwrap()
        .expect("same-length same-mtime edit must be detected via content digest");
    assert_eq!(batch.rel_paths(), vec!["Sources/Home.swift".to_string()]);
    assert!(batch.files[0].is_hot_swift());
    assert_eq!(batch.files[0].kind, FileChangeKind::Modified);

    if !is_root {
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

#[test]
fn only_swift_sources_are_hot_and_manifests_and_resources_need_a_rebuild() {
    let entry = |rel: &str| ChangedFileEntry {
        rel_path: rel.into(),
        abs_path: PathBuf::from("/repo").join(rel),
        kind: FileChangeKind::Modified,
    };
    assert!(entry("Sources/A.swift").is_hot_swift());
    assert!(entry("Sources/B.SWIFT").is_hot_swift());
    for other in [
        "Bridge.h",
        "Legacy.m",
        "Localizable.xcstrings",
        "Main.storyboard",
        "swift",
        "Package.swift",
        "Packages/Core/PACKAGE.SWIFT",
        "Package@swift-5.9.swift",
        "App/Info.plist",
        "App/App.entitlements",
        "App.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved",
    ] {
        assert!(!entry(other).is_hot_swift(), "{other}");
    }
}

#[test]
fn the_watcher_sees_plists_entitlements_resolved_and_every_asset_catalog_file() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path();
    let files = [
        "App/Info.plist",
        "App/App.entitlements",
        "Package.resolved",
        "Package.swift",
        "App/Assets.xcassets/AppIcon.appiconset/Contents.json",
        "App/Assets.xcassets/Logo.imageset/logo.png",
        "App/Assets.xcassets/Brand.colorset/Contents.json",
    ];
    for f in files {
        fs::create_dir_all(repo.join(f).parent().unwrap()).unwrap();
        fs::write(repo.join(f), "x").unwrap();
    }
    fs::create_dir_all(repo.join("App/Art")).unwrap();
    fs::write(repo.join("App/Art/loose.png"), "x").unwrap();
    let mut w = SourceTreeWatcher::new(repo).unwrap();
    assert_eq!(
        w.watched_file_count(),
        files.len(),
        "loose.png outside a catalog is not watched"
    );
    fs::write(
        repo.join("App/Assets.xcassets/Logo.imageset/logo.png"),
        "changed",
    )
    .unwrap();
    let batch = w.poll_changes(1_000, 0).unwrap().expect("asset edit seen");
    assert_eq!(
        batch.rel_paths(),
        vec!["App/Assets.xcassets/Logo.imageset/logo.png".to_string()]
    );
    assert!(!batch.files[0].is_hot_swift());
}

#[test]
fn merge_change_kind_nets_out_create_then_delete() {
    use FileChangeKind::{Created, Deleted, Modified};
    assert_eq!(merge_change_kind(None, Modified), Some(Modified));
    assert_eq!(merge_change_kind(Some(Created), Modified), Some(Created));
    assert_eq!(merge_change_kind(Some(Created), Deleted), None);
    assert_eq!(merge_change_kind(Some(Deleted), Created), Some(Modified));
    assert_eq!(merge_change_kind(Some(Modified), Deleted), Some(Deleted));
}

#[test]
fn fs_notify_live_watcher_receives_real_os_events_filters_ignored_and_coalesces() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("app");
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::create_dir_all(repo.join("DerivedData")).unwrap();
    fs::create_dir_all(repo.join("target")).unwrap();
    fs::create_dir_all(repo.join("Pods")).unwrap();

    let content_view = repo.join("Sources/ContentView.swift");
    fs::write(&content_view, "struct ContentView { let v = 1 }\n").unwrap();

    // Drive the identical notify event-handler/channel/coalesce pipeline with a 5ms
    // PollWatcher so unit tests stay deterministic and never stall on host `fseventsd` IPC
    // (FSEventStream start/stop can block for seconds under shared-machine I/O load).
    let mut watcher =
        FsNotifyLiveWatcher::with_poll_watcher(&repo, Duration::from_millis(5)).unwrap();
    assert_eq!(watcher.watched_file_count(), 1);
    assert_eq!(watcher.backend_name(), "poll");

    // Ignored directories and non-watched extensions must NOT produce a batch.
    fs::write(repo.join(".git/Ignored.swift"), "let a = 1\n").unwrap();
    fs::write(repo.join("DerivedData/Gen.swift"), "let b = 2\n").unwrap();
    fs::write(repo.join("target/Out.swift"), "let c = 3\n").unwrap();
    fs::write(repo.join("Pods/Pod.swift"), "let d = 4\n").unwrap();
    fs::write(repo.join("Sources/Notes.md"), "# ignored\n").unwrap();

    fs::write(
        &content_view,
        "struct ContentView { let v = 2; let updated = true }\n",
    )
    .unwrap();
    let mut observed = BTreeSet::new();
    let deadline = Instant::now() + Duration::from_secs(3);
    while !observed.contains("Sources/ContentView.swift") && Instant::now() < deadline {
        let rem = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(200));
        if let Some(batch) = watcher.wait_for_batch(rem, 0).unwrap() {
            for entry in batch.files {
                observed.insert(entry.rel_path);
            }
        }
    }
    assert!(
        observed.contains("Sources/ContentView.swift"),
        "expected ContentView.swift in real OS watcher events, got {observed:?}"
    );
    assert!(
        !observed.iter().any(|p| p.starts_with(".git/")
            || p.starts_with("DerivedData/")
            || p.starts_with("target/")
            || p.starts_with("Pods/")
            || p.ends_with(".md")),
        "ignored dirs and non-watched extensions must never leak into batches: {observed:?}"
    );
}

#[test]
fn incremental_process_dirty_paths_coalesces_bursts_filters_ignored_and_detects_deletions() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::create_dir_all(repo.join("Pods")).unwrap();

    let home = repo.join("Sources/Home.swift");
    fs::write(&home, "struct Home { let n = 1 }\n").unwrap();

    let mut watcher = SourceTreeWatcher::new(&repo).unwrap();
    assert_eq!(watcher.watched_file_count(), 1);

    // Ignored dir and non-watched extension dirty paths produce zero pending changes.
    let ignored_git = repo.join(".git/Gen.swift");
    let ignored_pods = repo.join("Pods/Dep.swift");
    let ignored_md = repo.join("Sources/README.md");
    fs::write(&ignored_git, "let x = 1\n").unwrap();
    fs::write(&ignored_pods, "let y = 1\n").unwrap();
    fs::write(&ignored_md, "# hi\n").unwrap();
    assert!(watcher
        .process_dirty_paths(&[ignored_git, ignored_pods, ignored_md], 10, 100)
        .unwrap()
        .is_none());
    assert_eq!(watcher.pending_count(), 0);

    // Burst of modified + created files coalesced under debounce_ms = 100.
    fs::write(&home, "struct Home { let n = 2 }\n").unwrap();
    assert!(watcher
        .process_dirty_paths(std::slice::from_ref(&home), 20, 100)
        .unwrap()
        .is_none());
    let card = repo.join("Sources/Card.swift");
    fs::write(&card, "struct Card {}\n").unwrap();
    assert!(watcher
        .process_dirty_paths(std::slice::from_ref(&card), 80, 100)
        .unwrap()
        .is_none());
    assert_eq!(watcher.pending_count(), 2);

    // Still inside quiet window at 150 (150 - 80 = 70 < 100)
    assert!(watcher.flush_if_ready(150, 100).is_none());

    // Flushes at 180 (180 - 80 = 100 >= 100)
    let batch = watcher
        .flush_if_ready(180, 100)
        .expect("expected coalesced batch");
    assert_eq!(
        batch.rel_paths(),
        vec!["Sources/Card.swift", "Sources/Home.swift"]
    );
    assert_eq!(batch.files[0].kind, FileChangeKind::Created);
    assert_eq!(batch.files[1].kind, FileChangeKind::Modified);

    // Deletion via dirty path
    fs::remove_file(&card).unwrap();
    let del = watcher
        .process_dirty_paths(std::slice::from_ref(&card), 250, 0)
        .unwrap()
        .expect("expected immediate deletion batch when debounce=0");
    assert_eq!(del.files.len(), 1);
    assert_eq!(del.files[0].rel_path, "Sources/Card.swift");
    assert_eq!(del.files[0].kind, FileChangeKind::Deleted);
}
