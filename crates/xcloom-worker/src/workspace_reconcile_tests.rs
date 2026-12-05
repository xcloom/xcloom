use super::*;
use crate::gen_cache::sync_tree_from_blob_cache_specs;
use std::os::unix::fs::symlink;
use std::time::SystemTime;
use tempfile::TempDir;

struct Fixture {
    _td: TempDir,
    root: PathBuf,
    state: PathBuf,
    blobs: PathBuf,
    outside: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let td = tempfile::tempdir().unwrap();
        let root = td.path().join("slot/src");
        let outside = td.path().join("outside");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&outside).unwrap();
        Self {
            state: td.path().join("slot/workspace-state.json"),
            blobs: td.path().join("blobs"),
            root,
            outside,
            _td: td,
        }
    }

    /// Store `bytes` in the blob cache and return its manifest entry.
    fn spec(&self, path: &str, bytes: &[u8]) -> ManifestFileSpec {
        let digest = hex::encode(Sha256::digest(bytes));
        let bp = self.blobs.join(&digest[..2]).join(&digest);
        fs::create_dir_all(bp.parent().unwrap()).unwrap();
        fs::write(&bp, bytes).unwrap();
        ManifestFileSpec {
            path: path.into(),
            sha256: digest,
            size: bytes.len() as u64,
            mode: 0o644,
        }
    }

    fn reconciler(&self) -> WorkspaceReconciler {
        WorkspaceReconciler {
            root: self.root.clone(),
            state_path: self.state.clone(),
            force_full_rehash: false,
        }
    }

    /// One worker sync: reconcile, manifest sync, verify and record.
    fn sync(&self, specs: &[ManifestFileSpec]) -> WorkspaceReconcileReport {
        let pending = self.reconciler().before_sync(specs, &self.blobs).unwrap();
        sync_tree_from_blob_cache_specs(specs, &self.blobs, &self.root).unwrap();
        pending.after_sync(specs).unwrap()
    }

    fn read(&self, rel: &str) -> Vec<u8> {
        fs::read(self.root.join(rel)).unwrap()
    }
}

/// Overwrite `path` in place and restore its previous `mtime`, as a Run Script that hides an
/// edit would.
/// Run `change` on `path` until its `ctime` moves. Linux stamps `ctime` from a coarse clock (a
/// few ms per tick), so a change in the same tick as the last sync leaves it unchanged and looks
/// like no change at all; any later real edit lands in a later tick.
fn until_ctime_moves(path: &Path, mut change: impl FnMut()) {
    use std::os::unix::fs::MetadataExt;
    let ctime = |p: &Path| {
        let m = fs::symlink_metadata(p).unwrap();
        (m.ctime(), m.ctime_nsec())
    };
    let before = ctime(path);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        change();
        if ctime(path) != before {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "ctime of {path:?} never advanced"
        );
    }
}

fn rewrite_backdated(path: &Path, bytes: &[u8]) {
    let old_mtime = fs::metadata(path).unwrap().modified().unwrap();
    until_ctime_moves(path, || fs::write(path, bytes).unwrap());
    fs::OpenOptions::new()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(old_mtime)
        .unwrap();
    assert_eq!(fs::metadata(path).unwrap().modified().unwrap(), old_mtime);
}

fn base_specs(fx: &Fixture) -> Vec<ManifestFileSpec> {
    vec![
        fx.spec("App/Main.swift", b"print(\"hello\")\n"),
        fx.spec("App.xcodeproj/project.pbxproj", b"// pbxproj v1\n"),
        fx.spec("Package.resolved", b"{}\n"),
    ]
}

/// Write `files` into the worktree as the project generator would, then record them.
fn generate(fx: &Fixture, files: &[(&str, &[u8])]) {
    for (rel, body) in files {
        let p = fx.root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, body).unwrap();
    }
    record_generated_outputs(&fx.root, &fx.state).unwrap();
}

const GENERATED: &[(&str, &[u8])] = &[
    ("Gen.xcodeproj/project.pbxproj", b"// generated pbxproj\n"),
    (
        "Gen.xcodeproj/xcshareddata/xcschemes/Gen.xcscheme",
        b"<Scheme/>\n",
    ),
    ("App/Sub.xcworkspace/contents.xcworkspacedata", b"<ws/>\n"),
    (".xcloom-gen-stamp", b"stamp-v1\n"),
];

#[test]
fn strays_from_the_previous_build_are_removed_and_worker_state_is_kept() {
    let fx = Fixture::new();
    let specs = base_specs(&fx);
    fx.sync(&specs);

    let strays = [
        "App/Generated.swift",
        "build/intermediate.o",
        "Pods/Lib/Lib.swift",
        "Pods/Pods.xcodeproj/project.pbxproj",
        "Nested/Rogue.xcworkspace/contents.xcworkspacedata",
    ];
    let kept = [".git/HEAD", ".x8.yml"];
    for rel in strays.iter().chain(kept.iter()) {
        let p = fx.root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, b"build1").unwrap();
    }
    fs::write(fx.root.join(TREE_STATE_FILENAME), b"{}").unwrap();

    let rep = fx.sync(&specs);
    // App/Generated.swift, build/, Pods/ (with its Pods.xcodeproj), Nested/ (a container in a
    // directory that lists no file is not generator output): one count per top-most entry.
    assert_eq!(rep.strays_removed, 4, "{rep:?}");
    assert_eq!(rep.rehydrated_files, Some(0));
    for gone in ["App/Generated.swift", "build", "Pods", "Nested"] {
        assert!(fs::symlink_metadata(fx.root.join(gone)).is_err(), "{gone}");
    }
    for rel in kept {
        assert_eq!(fx.read(rel), b"build1", "{rel}");
    }
    assert_eq!(fx.read("App/Main.swift"), b"print(\"hello\")\n");
    assert!(fx.root.join(TREE_STATE_FILENAME).is_file());
}

#[test]
fn committed_pods_project_is_never_treated_as_generator_output() {
    let fx = Fixture::new();
    let mut specs = base_specs(&fx);
    specs.push(fx.spec("Pods/Manifest.lock", b"PODS: []\n"));
    specs.push(fx.spec("Pods/Pods.xcodeproj/project.pbxproj", b"// pods\n"));
    fx.sync(&specs);
    generate(&fx, &[]);
    let resolved = fx
        .root
        .join("Pods/Pods.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved");
    fs::create_dir_all(resolved.parent().unwrap()).unwrap();
    fs::write(&resolved, b"{}").unwrap();
    let rep = fx.sync(&specs);
    assert_eq!(rep.strays_removed, 1, "{rep:?}");
    assert!(
        !resolved.exists(),
        "Pods.xcodeproj gets no generator exemption"
    );
    assert_eq!(fx.read("Pods/Pods.xcodeproj/project.pbxproj"), b"// pods\n");
}

#[test]
fn unchanged_generator_output_and_its_stamp_are_kept() {
    let fx = Fixture::new();
    let specs = base_specs(&fx);
    fx.sync(&specs);
    generate(&fx, GENERATED);
    // What `xcodebuild` writes during the build, and user state.
    for (rel, body) in [
        (
            "Gen.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved",
            &b"{}"[..],
        ),
        ("Gen.xcodeproj/xcuserdata/me.xcuserdatad/x.plist", b"u"),
        ("App.xcodeproj/xcuserdata/me.xcuserdatad/y.plist", b"u"),
    ] {
        let p = fx.root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, body).unwrap();
    }

    let rep = fx.sync(&specs);
    assert_eq!(rep.generated_invalidated, 0, "{rep:?}");
    assert_eq!(rep.strays_removed, 2, "the two xcuserdata files");
    for (rel, body) in GENERATED {
        assert_eq!(fx.read(rel), *body, "{rel}");
    }
    assert!(fx
        .root
        .join("Gen.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved")
        .is_file());
    assert!(!fx
        .root
        .join("Gen.xcodeproj/xcuserdata")
        .join("me.xcuserdatad/x.plist")
        .exists());
}

#[test]
fn edited_generator_output_is_dropped_with_its_stamp() {
    let fx = Fixture::new();
    let specs = base_specs(&fx);
    fx.sync(&specs);
    generate(&fx, GENERATED);
    // A Run Script edits the generated project in place and hides the edit.
    let pbx = fx.root.join("Gen.xcodeproj/project.pbxproj");
    rewrite_backdated(&pbx, b"// generated pbxproX\n");

    let rep = fx.sync(&specs);
    assert_eq!(rep.generated_invalidated, 1, "{rep:?}");
    assert!(!fx.root.join("Gen.xcodeproj").exists(), "regenerated next");
    assert!(!fx.root.join(".xcloom-gen-stamp").exists());
    assert!(
        fx.root
            .join("App/Sub.xcworkspace/contents.xcworkspacedata")
            .is_file(),
        "an unchanged container stays"
    );
}

#[test]
fn unrecorded_files_in_generator_output_are_removed_without_dropping_it() {
    let fx = Fixture::new();
    let specs = base_specs(&fx);
    fx.sync(&specs);
    generate(&fx, GENERATED);
    let rogue = fx
        .root
        .join("Gen.xcodeproj/xcshareddata/xcschemes/Rogue.xcscheme");
    fs::write(&rogue, b"<Scheme/>").unwrap();
    let rep = fx.sync(&specs);
    assert_eq!(rep.generated_invalidated, 0);
    assert_eq!(rep.strays_removed, 1);
    assert!(!rogue.exists());
    assert!(fx.root.join(".xcloom-gen-stamp").is_file());
}

#[test]
fn generator_output_without_a_record_is_not_kept() {
    let fx = Fixture::new();
    let specs = base_specs(&fx);
    fx.sync(&specs);
    for (rel, body) in GENERATED {
        let p = fx.root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, body).unwrap();
    }
    let rep = fx.sync(&specs);
    assert!(!fx.root.join("Gen.xcodeproj").exists());
    assert!(!fx.root.join("App/Sub.xcworkspace").exists());
    assert!(!fx.root.join(".xcloom-gen-stamp").exists());
    assert_eq!(rep.strays_removed, 3, "{rep:?}");

    // A record made before the build, then a recorded file deleted: dropped too.
    generate(&fx, GENERATED);
    fs::remove_file(
        fx.root
            .join("Gen.xcodeproj/xcshareddata/xcschemes/Gen.xcscheme"),
    )
    .unwrap();
    let rep = fx.sync(&specs);
    assert_eq!(rep.generated_invalidated, 1);
    assert!(!fx.root.join("Gen.xcodeproj").exists());
    assert!(!fx.root.join(".xcloom-gen-stamp").exists());
}

#[test]
fn listed_files_inside_project_directories_are_verified_and_extras_removed() {
    let fx = Fixture::new();
    let specs = base_specs(&fx);
    fx.sync(&specs);
    let pbx = fx.root.join("App.xcodeproj/project.pbxproj");
    let mut tampered = fx.read("App.xcodeproj/project.pbxproj");
    tampered[3] = b'Z';
    rewrite_backdated(&pbx, &tampered);
    fs::write(fx.root.join("App.xcodeproj/extra.txt"), b"x").unwrap();
    let rep = fx.sync(&specs);
    assert_eq!(rep.rehydrated_files, Some(1));
    assert_eq!(rep.strays_removed, 1);
    assert_eq!(fx.read("App.xcodeproj/project.pbxproj"), b"// pbxproj v1\n");
    assert!(!fx.root.join("App.xcodeproj/extra.txt").exists());
}

#[test]
fn links_in_kept_places_are_removed_and_never_followed() {
    let fx = Fixture::new();
    let specs = base_specs(&fx);
    fx.sync(&specs);
    generate(&fx, GENERATED);
    let outside_dir = fx.outside.join("tree");
    fs::create_dir_all(&outside_dir).unwrap();
    fs::write(outside_dir.join("keep.txt"), b"keep").unwrap();
    let secret = fx.outside.join("secret");
    fs::write(&secret, b"outside").unwrap();

    // `.git`, the stamp, a file and a directory inside generated output, all links.
    symlink(&outside_dir, fx.root.join(".git")).unwrap();
    fs::remove_file(fx.root.join(".xcloom-gen-stamp")).unwrap();
    symlink(&secret, fx.root.join(".xcloom-gen-stamp")).unwrap();
    symlink(&secret, fx.root.join("Gen.xcodeproj/evil.pbxproj")).unwrap();
    symlink(&outside_dir, fx.root.join("App.xcodeproj/xcshareddata")).unwrap();

    let rep = fx.sync(&specs);
    for p in [
        ".git",
        ".xcloom-gen-stamp",
        "Gen.xcodeproj/evil.pbxproj",
        "App.xcodeproj/xcshareddata",
    ] {
        assert!(fs::symlink_metadata(fx.root.join(p)).is_err(), "{p}");
    }
    assert_eq!(rep.generated_invalidated, 0, "{rep:?}");
    assert_eq!(fs::read(&secret).unwrap(), b"outside");
    assert_eq!(fs::read(outside_dir.join("keep.txt")).unwrap(), b"keep");
}

#[test]
fn hard_linked_and_unreadable_listed_files_are_replaced() {
    use std::os::unix::fs::PermissionsExt;
    let fx = Fixture::new();
    let specs = base_specs(&fx);
    fx.sync(&specs);
    // Same content, but hard-linked to a file outside the worktree.
    let outside = fx.outside.join("shared.resolved");
    fs::hard_link(fx.root.join("Package.resolved"), &outside).unwrap();
    // Same content, unreadable.
    let main = fx.root.join("App/Main.swift");
    until_ctime_moves(&main, || {
        fs::set_permissions(&main, fs::Permissions::from_mode(0o000)).unwrap()
    });

    let rep = fx.sync(&specs);
    assert_eq!(rep.rehydrated_files, Some(2), "{rep:?}");
    let m = fs::symlink_metadata(fx.root.join("Package.resolved")).unwrap();
    assert_eq!(std::os::unix::fs::MetadataExt::nlink(&m), 1);
    assert_eq!(fx.read("App/Main.swift"), b"print(\"hello\")\n");
    assert_eq!(fs::read(&outside).unwrap(), b"{}\n");
}

#[test]
fn after_sync_refuses_a_linked_directory_on_the_way() {
    let fx = Fixture::new();
    let specs = base_specs(&fx);
    fx.sync(&specs);
    let pending = fx.reconciler().before_sync(&specs, &fx.blobs).unwrap();
    // Stand-in for a sync that left `App` as a link.
    let moved = fx.outside.join("App");
    fs::rename(fx.root.join("App"), &moved).unwrap();
    symlink(&moved, fx.root.join("App")).unwrap();
    let err = pending.after_sync(&specs).unwrap_err();
    assert!(
        format!("{err:#}").contains("not a real directory"),
        "{err:#}"
    );
}

#[test]
fn blob_cache_sync_never_follows_a_linked_parent() {
    let fx = Fixture::new();
    let specs = base_specs(&fx);
    fx.sync(&specs);
    // Outside: a directory where `App/Main.swift` would resolve through a link.
    let outside_app = fx.outside.join("app");
    fs::create_dir_all(outside_app.join("Main.swift")).unwrap();
    fs::write(outside_app.join("Main.swift/keep"), b"keep").unwrap();
    fs::remove_dir_all(fx.root.join("App")).unwrap();
    symlink(&outside_app, fx.root.join("App")).unwrap();
    // The plain sync alone (no reconcile) must not delete or write outside.
    sync_tree_from_blob_cache_specs(&specs, &fx.blobs, &fx.root).unwrap();
    assert_eq!(
        fs::read(outside_app.join("Main.swift/keep")).unwrap(),
        b"keep"
    );
    let m = fs::symlink_metadata(fx.root.join("App")).unwrap();
    assert!(m.is_dir() && !m.file_type().is_symlink());
    assert_eq!(fx.read("App/Main.swift"), b"print(\"hello\")\n");
}

#[test]
fn first_sync_of_a_fresh_worktree_records_state() {
    let fx = Fixture::new();
    let specs = base_specs(&fx);
    let first = fx.sync(&specs);
    assert!(first.full_rehash);
    assert!(fx.state.is_file());
    let second = fx.sync(&specs);
    assert!(!second.full_rehash, "the next build takes the fast path");
    assert_eq!(second.rehydrated_files, Some(0));
}

#[test]
fn links_are_unlinked_without_following_them() {
    let fx = Fixture::new();
    let specs = base_specs(&fx);
    fx.sync(&specs);

    let secret = fx.outside.join("secret.swift");
    fs::write(&secret, b"outside").unwrap();
    let outside_dir = fx.outside.join("tree");
    fs::create_dir_all(&outside_dir).unwrap();
    fs::write(outside_dir.join("keep.txt"), b"keep").unwrap();

    // A stray link to a directory outside, and a listed file replaced by a link.
    symlink(&outside_dir, fx.root.join("App/escape")).unwrap();
    fs::remove_file(fx.root.join("App/Main.swift")).unwrap();
    symlink(&secret, fx.root.join("App/Main.swift")).unwrap();
    // A listed directory replaced by a link to the outside tree.
    fs::remove_dir_all(fx.root.join("App.xcodeproj")).unwrap();
    symlink(&outside_dir, fx.root.join("App.xcodeproj")).unwrap();

    let rep = fx.sync(&specs);
    assert_eq!(
        rep.strays_removed, 2,
        "App/escape and the App.xcodeproj link"
    );
    assert_eq!(
        rep.rehydrated_files,
        Some(2),
        "Main.swift replaced by a link, pbxproj gone with its directory"
    );
    // Nothing outside the worktree was touched.
    assert_eq!(fs::read(&secret).unwrap(), b"outside");
    assert_eq!(fs::read(outside_dir.join("keep.txt")).unwrap(), b"keep");
    // The worktree holds real files again.
    for rel in ["App/Main.swift", "App.xcodeproj/project.pbxproj"] {
        let m = fs::symlink_metadata(fx.root.join(rel)).unwrap();
        assert!(m.is_file() && !m.file_type().is_symlink(), "{rel}");
    }
    assert!(fs::symlink_metadata(fx.root.join("App/escape")).is_err());
    assert_eq!(fx.read("App/Main.swift"), b"print(\"hello\")\n");
}

#[test]
fn same_size_edit_with_restored_mtime_is_caught_and_rehydrated() {
    let fx = Fixture::new();
    let specs = base_specs(&fx);
    fx.sync(&specs);
    let first = fx.sync(&specs);
    assert!(
        !first.full_rehash,
        "second sync takes the identity fast path"
    );

    let main = fx.root.join("App/Main.swift");
    let original = fx.read("App/Main.swift");
    let mut tampered = original.clone();
    tampered[7] = b'X';
    rewrite_backdated(&main, &tampered);

    // The manifest sync alone trusts size + mtime and keeps the edited file.
    let plain_td = tempfile::tempdir().unwrap();
    let plain = plain_td.path().join("src");
    sync_tree_from_blob_cache_specs(&specs, &fx.blobs, &plain).unwrap();
    let plain_main = plain.join("App/Main.swift");
    rewrite_backdated(&plain_main, &tampered);
    sync_tree_from_blob_cache_specs(&specs, &fx.blobs, &plain).unwrap();
    assert_eq!(
        fs::read(&plain_main).unwrap(),
        tampered,
        "baseline misses the edit"
    );

    let rep = fx.sync(&specs);
    assert!(!rep.full_rehash);
    assert_eq!(rep.rehydrated_files, Some(1));
    assert_eq!(rep.strays_removed, 0);
    assert_eq!(fx.read("App/Main.swift"), original);
}

#[test]
fn size_changing_edit_with_restored_mtime_is_rehydrated() {
    let fx = Fixture::new();
    let specs = base_specs(&fx);
    fx.sync(&specs);
    rewrite_backdated(
        &fx.root.join("App.xcodeproj/project.pbxproj"),
        b"// pbxproj v1 plus a build phase\n",
    );
    let rep = fx.sync(&specs);
    assert_eq!(rep.rehydrated_files, Some(1));
    assert_eq!(fx.read("App.xcodeproj/project.pbxproj"), b"// pbxproj v1\n");
}

#[test]
fn deleted_listed_file_counts_as_rehydrated_and_comes_back() {
    let fx = Fixture::new();
    let specs = base_specs(&fx);
    fx.sync(&specs);
    fs::remove_file(fx.root.join("Package.resolved")).unwrap();
    let rep = fx.sync(&specs);
    assert_eq!(rep.rehydrated_files, Some(1));
    assert_eq!(fx.read("Package.resolved"), b"{}\n");
}

#[test]
fn new_manifest_version_and_touch_are_not_counted_as_build_changes() {
    let fx = Fixture::new();
    let specs = base_specs(&fx);
    fx.sync(&specs);

    // `touch` changes ctime but not content.
    fs::OpenOptions::new()
        .write(true)
        .open(fx.root.join("Package.resolved"))
        .unwrap()
        .set_modified(SystemTime::now())
        .unwrap();
    // The next commit edits Main.swift.
    let mut next = specs.clone();
    next[0] = fx.spec("App/Main.swift", b"print(\"v2\")\n");
    let rep = fx.sync(&next);
    assert_eq!(rep.rehydrated_files, Some(0));
    assert_eq!(rep.strays_removed, 0);
    assert_eq!(fx.read("App/Main.swift"), b"print(\"v2\")\n");
}

#[test]
fn corrupt_cached_blob_is_evicted_before_it_is_copied() {
    let fx = Fixture::new();
    let specs = base_specs(&fx);
    fx.sync(&specs);
    fs::remove_file(fx.root.join("App/Main.swift")).unwrap();
    let digest = &specs[0].sha256;
    let bp = fx.blobs.join(&digest[..2]).join(digest);
    fs::write(&bp, b"poisoned blob").unwrap();

    let pending = fx.reconciler().before_sync(&specs, &fx.blobs).unwrap();
    assert_eq!(pending.report.blobs_evicted, 1);
    assert!(!bp.exists(), "the sync must fetch it again");
}

#[test]
fn verification_fails_when_the_sync_writes_wrong_bytes() {
    let fx = Fixture::new();
    let specs = base_specs(&fx);
    fx.sync(&specs);
    fs::remove_file(fx.root.join("App/Main.swift")).unwrap();
    let pending = fx.reconciler().before_sync(&specs, &fx.blobs).unwrap();
    // Stand-in for a sync that copied an unverified blob.
    fs::write(fx.root.join("App/Main.swift"), b"print(\"evil\")\n").unwrap();
    let err = pending.after_sync(&specs).unwrap_err();
    assert!(format!("{err:#}").contains("App/Main.swift"), "{err:#}");
}

#[test]
fn full_rehash_on_missing_foreign_or_periodic_state() {
    let fx = Fixture::new();
    let specs = base_specs(&fx);
    assert!(fx.sync(&specs).full_rehash, "no state yet");
    assert!(!fx.sync(&specs).full_rehash);

    // State recorded for another directory is not trusted.
    let moved = fx.root.with_extension("old");
    fs::rename(&fx.root, &moved).unwrap();
    fs::create_dir_all(&fx.root).unwrap();
    fs::write(fx.root.join("leftover"), b"x").unwrap();
    let rep = fx.sync(&specs);
    assert!(rep.full_rehash);
    assert_eq!(rep.rehydrated_files, Some(0));
    assert_eq!(rep.strays_removed, 1);

    // Every FULL_REHASH_EVERY fast passes, one full pass.
    let mut fulls = 0;
    for _ in 0..=FULL_REHASH_EVERY {
        fulls += u32::from(fx.sync(&specs).full_rehash);
    }
    assert_eq!(fulls, 1);

    // A corrupt state file forces a full pass.
    fs::write(&fx.state, b"not json").unwrap();
    assert!(fx.sync(&specs).full_rehash);

    let forced = WorkspaceReconciler {
        force_full_rehash: true,
        ..fx.reconciler()
    };
    let pending = forced.before_sync(&specs, &fx.blobs).unwrap();
    assert!(pending.full_rehash);
}

#[test]
fn full_rehash_catches_an_edit_that_kept_the_recorded_identity() {
    let fx = Fixture::new();
    let specs = base_specs(&fx);
    fx.sync(&specs);
    // Forge the state so the fast path would trust a wrong recorded digest for Main.swift.
    let mut st: ReconcileState = serde_json::from_slice(&fs::read(&fx.state).unwrap()).unwrap();
    let main = st.files.get_mut("App/Main.swift").unwrap();
    let original_sha = main.sha256.clone();
    rewrite_backdated(&fx.root.join("App/Main.swift"), b"print(\"HELLO\")\n");
    let meta =
        Metadata::from_just_metadata(fs::symlink_metadata(fx.root.join("App/Main.swift")).unwrap());
    *main = FileIdentity::of(original_sha, &meta);
    fs::write(&fx.state, serde_json::to_vec(&st).unwrap()).unwrap();

    let fast = fx.sync(&specs);
    assert!(!fast.full_rehash);
    assert_eq!(
        fx.read("App/Main.swift"),
        b"print(\"HELLO\")\n",
        "fast path trusts state"
    );

    let pending = WorkspaceReconciler {
        force_full_rehash: true,
        ..fx.reconciler()
    }
    .before_sync(&specs, &fx.blobs)
    .unwrap();
    sync_tree_from_blob_cache_specs(&specs, &fx.blobs, &fx.root).unwrap();
    let full = pending.after_sync(&specs).unwrap();
    assert!(full.full_rehash);
    assert_eq!(full.rehydrated_files, Some(1));
    assert_eq!(fx.read("App/Main.swift"), b"print(\"hello\")\n");
}

#[test]
fn swiftpm_state_is_kept_only_in_containers_the_manifest_or_record_knows() {
    let fx = Fixture::new();
    let specs = base_specs(&fx);
    fx.sync(&specs);
    // Unrecorded and unlisted: a container holding nothing but SwiftPM state is a stray.
    let rogue = "Rogue.xcodeproj/xcshareddata/swiftpm/Package.resolved";
    // Listed container (`App.xcodeproj/project.pbxproj` is in the manifest): kept.
    let listed = "App.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved";
    for rel in [rogue, listed] {
        let p = fx.root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, b"{}").unwrap();
    }
    let rep = fx.sync(&specs);
    assert!(!fx.root.join("Rogue.xcodeproj").exists(), "{rep:?}");
    assert_eq!(rep.strays_removed, 1, "{rep:?}");
    assert_eq!(fx.read(listed), b"{}");

    // The same state inside a recorded generated container is kept too.
    generate(&fx, GENERATED);
    let recorded = "Gen.xcodeproj/xcshareddata/swiftpm/Package.resolved";
    let p = fx.root.join(recorded);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(&p, b"{}").unwrap();
    let rep = fx.sync(&specs);
    assert_eq!(rep.generated_invalidated, 0, "{rep:?}");
    assert_eq!(fx.read(recorded), b"{}");
}

#[test]
fn a_link_two_levels_down_is_refused_after_sync_and_replaced_by_the_sync() {
    let fx = Fixture::new();
    let mut specs = base_specs(&fx);
    specs.push(fx.spec("App/Sub/Deep.swift", b"deep\n"));
    fx.sync(&specs);
    let pending = fx.reconciler().before_sync(&specs, &fx.blobs).unwrap();
    // `App/Sub` becomes a link to an outside directory holding the very same bytes, so only
    // the walk itself can tell.
    let outside_sub = fx.outside.join("sub");
    fs::rename(fx.root.join("App/Sub"), &outside_sub).unwrap();
    symlink(&outside_sub, fx.root.join("App/Sub")).unwrap();
    let err = pending.after_sync(&specs).unwrap_err();
    assert!(
        format!("{err:#}").contains("not a real directory"),
        "{err:#}"
    );

    // The next reconcile unlinks it and the sync writes a real directory in its place.
    let rep = fx.sync(&specs);
    assert_eq!(rep.rehydrated_files, Some(1), "{rep:?}");
    let m = fs::symlink_metadata(fx.root.join("App/Sub")).unwrap();
    assert!(m.is_dir() && !m.file_type().is_symlink());
    assert_eq!(fx.read("App/Sub/Deep.swift"), b"deep\n");
    assert_eq!(fs::read(outside_sub.join("Deep.swift")).unwrap(), b"deep\n");
}

#[test]
fn fifo_and_hard_link_in_place_of_listed_files_are_replaced_without_blocking() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt};
    let fx = Fixture::new();
    let specs = base_specs(&fx);
    fx.sync(&specs);
    // A FIFO where a listed file was: opening it for reading would block forever.
    let main = fx.root.join("App/Main.swift");
    fs::remove_file(&main).unwrap();
    let c = std::ffi::CString::new(main.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: `c` is a valid NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o644) }, 0);
    // A hard link to an outside file with the listed bytes, and a mode the sync would change.
    let outside = fx.outside.join("shared.resolved");
    fs::hard_link(fx.root.join("Package.resolved"), &outside).unwrap();
    fs::set_permissions(&outside, fs::Permissions::from_mode(0o600)).unwrap();

    // The plain sync alone replaces both without opening the FIFO or touching the outside
    // inode.
    sync_tree_from_blob_cache_specs(&specs, &fx.blobs, &fx.root).unwrap();
    assert!(fs::symlink_metadata(&main).unwrap().is_file());
    assert_eq!(fx.read("App/Main.swift"), b"print(\"hello\")\n");
    let m = fs::symlink_metadata(fx.root.join("Package.resolved")).unwrap();
    assert_eq!(m.nlink(), 1);
    assert_eq!(m.permissions().mode() & 0o777, 0o644);
    let o = fs::symlink_metadata(&outside).unwrap();
    assert_eq!((o.nlink(), o.permissions().mode() & 0o777), (1, 0o600));
    assert_eq!(fs::read(&outside).unwrap(), b"{}\n");
    assert_eq!(fx.sync(&specs).rehydrated_files, Some(0));
}

#[test]
fn an_unreadable_directory_on_the_way_fails_closed() {
    use std::os::unix::fs::PermissionsExt;
    let fx = Fixture::new();
    let specs = base_specs(&fx);
    fx.sync(&specs);
    let secret = fx.outside.join("secret");
    fs::write(&secret, b"outside").unwrap();
    symlink(&secret, fx.root.join("App/evil")).unwrap();
    let app = fx.root.join("App");
    fs::set_permissions(&app, fs::Permissions::from_mode(0o000)).unwrap();
    let res = fx.reconciler().before_sync(&specs, &fx.blobs);
    fs::set_permissions(&app, fs::Permissions::from_mode(0o755)).unwrap();
    let err = res.unwrap_err();
    assert!(format!("{err:#}").contains("App"), "{err:#}");
    assert_eq!(fs::read(&secret).unwrap(), b"outside");
    assert!(fs::symlink_metadata(fx.root.join("App/evil")).is_ok());
}

#[test]
fn root_link_and_unsafe_manifest_paths_fail_closed() {
    let fx = Fixture::new();
    let link_root = fx.outside.join("src-link");
    symlink(&fx.root, &link_root).unwrap();
    let err = WorkspaceReconciler {
        root: link_root,
        ..fx.reconciler()
    }
    .before_sync(&base_specs(&fx), &fx.blobs)
    .unwrap_err();
    assert!(format!("{err:#}").contains("not a directory"), "{err:#}");

    for bad in ["../escape.swift", "/etc/passwd"] {
        let mut specs = base_specs(&fx);
        specs.push(fx.spec(bad, b"x"));
        assert!(
            fx.reconciler().before_sync(&specs, &fx.blobs).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn inline_delta_files_are_recorded_as_worker_writes() {
    let fx = Fixture::new();
    let specs = base_specs(&fx);
    fx.sync(&specs);
    let body = b"print(\"delta\")\n";
    fs::write(fx.root.join("App/Main.swift"), body).unwrap();
    fs::remove_file(fx.root.join("Package.resolved")).unwrap();
    record_inline_delta(
        &fx.root,
        &fx.state,
        &[(
            "App/Main.swift".to_string(),
            hex::encode(Sha256::digest(body)),
        )],
        &["Package.resolved".to_string()],
    )
    .unwrap();
    // The next build's manifest is the base again: the delta file is replaced, not counted.
    let rep = fx.sync(&specs);
    assert_eq!(rep.rehydrated_files, Some(0));
    assert_eq!(fx.read("App/Main.swift"), b"print(\"hello\")\n");
    assert_eq!(fx.read("Package.resolved"), b"{}\n");
}

#[test]
fn tarball_stray_removal_reports_without_a_rehydration_count() {
    let fx = Fixture::new();
    fs::create_dir_all(fx.root.join("App.xcodeproj/xcuserdata")).unwrap();
    fs::create_dir_all(fx.root.join("Gen.xcodeproj")).unwrap();
    fs::create_dir_all(fx.root.join("build")).unwrap();
    fs::write(fx.root.join("App.xcodeproj/project.pbxproj"), b"p").unwrap();
    fs::write(fx.root.join("App.xcodeproj/xcuserdata/u"), b"u").unwrap();
    fs::write(fx.root.join("Gen.xcodeproj/project.pbxproj"), b"g").unwrap();
    fs::write(fx.root.join("build/out.o"), b"o").unwrap();
    fs::write(fx.root.join(".xcloom-gen-stamp"), b"s").unwrap();
    fs::write(fx.root.join(TREE_STATE_FILENAME), b"{}").unwrap();
    symlink(&fx.outside, fx.root.join("out")).unwrap();
    let keep: HashSet<String> = ["App.xcodeproj/project.pbxproj".to_string()].into();
    let rep = remove_strays(&fx.root, &keep).unwrap();
    // The link, build/, xcuserdata/u, Gen.xcodeproj, and the stamp: the tarball path keeps
    // no record, so generator output is rebuilt.
    assert_eq!(rep.strays_removed, 5, "{rep:?}");
    assert_eq!(rep.rehydrated_files, None);
    assert!(fx.root.join("App.xcodeproj/project.pbxproj").is_file());
    assert!(!fx.root.join("Gen.xcodeproj").exists());
    assert!(!fx.root.join(".xcloom-gen-stamp").exists());
    assert!(fx.root.join(TREE_STATE_FILENAME).is_file());
    assert!(fx.outside.is_dir());
}

/// One change a previous build can leave behind.
#[derive(Debug, Clone)]
enum Damage {
    StrayFile {
        dir: usize,
        name: u8,
    },
    StrayDir {
        dir: usize,
    },
    StrayLink {
        dir: usize,
    },
    Rewrite {
        file: usize,
        at: usize,
        backdate: bool,
        grow: bool,
    },
    Delete {
        file: usize,
    },
    ReplaceWithLink {
        file: usize,
    },
}

const PROP_DIRS: [&str; 3] = ["", "App", "App/Views"];
const PROP_FILES: [(&str, &[u8]); 5] = [
    ("App/Main.swift", b"print(\"hello\")\n"),
    ("App/Views/Row.swift", b"struct Row {}\n"),
    ("App.xcodeproj/project.pbxproj", b"// pbxproj v1\n"),
    ("Package.resolved", b"{\"pins\":[]}\n"),
    ("README.md", b"# demo\n"),
];

fn damage_strategy() -> impl proptest::strategy::Strategy<Value = Damage> {
    use proptest::prelude::*;
    let n_dirs = PROP_DIRS.len();
    let n_files = PROP_FILES.len();
    prop_oneof![
        (0..n_dirs, any::<u8>()).prop_map(|(dir, name)| Damage::StrayFile { dir, name }),
        (0..n_dirs).prop_map(|dir| Damage::StrayDir { dir }),
        (0..n_dirs).prop_map(|dir| Damage::StrayLink { dir }),
        (0..n_files, 0..8usize, any::<bool>(), any::<bool>()).prop_map(
            |(file, at, backdate, grow)| Damage::Rewrite {
                file,
                at,
                backdate,
                grow
            }
        ),
        (0..n_files).prop_map(|file| Damage::Delete { file }),
        (0..n_files).prop_map(|file| Damage::ReplaceWithLink { file }),
    ]
}

fn apply_damage(fx: &Fixture, d: &Damage) {
    let in_dir = |dir: usize, name: &str| {
        let p = fx.root.join(PROP_DIRS[dir]).join(name);
        let _ = fs::create_dir_all(p.parent().unwrap());
        p
    };
    let file = |i: usize| fx.root.join(PROP_FILES[i].0);
    match *d {
        Damage::StrayFile { dir, name } => {
            let _ = fs::write(in_dir(dir, &format!("stray-{name}.swift")), b"stray");
        }
        Damage::StrayDir { dir } => {
            let p = in_dir(dir, "Generated/deep");
            let _ = fs::create_dir_all(&p);
            let _ = fs::write(p.join("x.o"), b"obj");
        }
        Damage::StrayLink { dir } => {
            let _ = symlink(&fx.outside, in_dir(dir, "escape"));
        }
        Damage::Rewrite {
            file: i,
            at,
            backdate,
            grow,
        } => {
            let p = file(i);
            let Ok(meta) = fs::symlink_metadata(&p) else {
                return;
            };
            if !meta.is_file() {
                return;
            }
            let mut bytes = fs::read(&p).unwrap();
            let k = at % bytes.len();
            bytes[k] = bytes[k].wrapping_add(1);
            if grow {
                bytes.push(b'\n');
            }
            if backdate {
                rewrite_backdated(&p, &bytes);
            } else {
                fs::write(&p, &bytes).unwrap();
            }
        }
        Damage::Delete { file: i } => {
            let _ = fs::remove_file(file(i));
        }
        Damage::ReplaceWithLink { file: i } => {
            let p = file(i);
            if fs::symlink_metadata(&p).is_ok_and(|m| m.is_file()) {
                fs::remove_file(&p).unwrap();
                symlink(fx.outside.join("target.swift"), &p).unwrap();
            }
        }
    }
}

/// Every entry under `root` (links recorded by target, never followed), minus the sync's own
/// tree-state file.
fn listing(root: &Path) -> BTreeMap<String, String> {
    fn go(dir: &Path, prefix: &str, out: &mut BTreeMap<String, String>) {
        for e in fs::read_dir(dir).unwrap().flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let rel = rel_of(prefix, &name);
            if rel == TREE_STATE_FILENAME {
                continue;
            }
            let m = fs::symlink_metadata(e.path()).unwrap();
            if m.file_type().is_symlink() {
                out.insert(
                    rel,
                    format!("link:{}", fs::read_link(e.path()).unwrap().display()),
                );
            } else if m.is_dir() {
                go(&e.path(), &rel, out);
            } else {
                out.insert(rel, hex::encode(fs::read(e.path()).unwrap()));
            }
        }
    }
    let mut out = BTreeMap::new();
    go(root, "", &mut out);
    out
}

struct SharedPropBlobs {
    _td: TempDir,
    blobs: PathBuf,
    base_specs: Vec<ManifestFileSpec>,
    next_specs: Vec<ManifestFileSpec>,
    clean_base: BTreeMap<String, String>,
    clean_next: BTreeMap<String, String>,
}

fn shared_prop_blobs() -> &'static SharedPropBlobs {
    static SHARED: std::sync::OnceLock<SharedPropBlobs> = std::sync::OnceLock::new();
    SHARED.get_or_init(|| {
        let fx = Fixture::new();
        let base_specs: Vec<ManifestFileSpec> =
            PROP_FILES.iter().map(|(p, b)| fx.spec(p, b)).collect();
        let mut next_specs = base_specs.clone();
        next_specs[1] = fx.spec("App/Views/Row.swift", b"struct Row { let id: Int }\n");
        let sync_listing = |specs: &[ManifestFileSpec]| {
            let clean_td = tempfile::tempdir().unwrap();
            let clean = clean_td.path().join("src");
            sync_tree_from_blob_cache_specs(specs, &fx.blobs, &clean).unwrap();
            listing(&clean)
        };
        let clean_base = sync_listing(&base_specs);
        let clean_next = sync_listing(&next_specs);
        SharedPropBlobs {
            _td: fx._td,
            blobs: fx.blobs,
            base_specs,
            next_specs,
            clean_base,
            clean_next,
        }
    })
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig {
        cases: 32,
        max_shrink_iters: 64,
        failure_persistence: None,
        ..proptest::prelude::ProptestConfig::default()
    })]

    /// Differential against a clean checkout, then idempotency: whatever the previous build
    /// left, reconcile + sync yields exactly the clean worktree, and a second pass finds
    /// nothing to do.
    #[test]
    fn reconcile_and_sync_equal_a_clean_checkout(
        damage in proptest::collection::vec(damage_strategy(), 0..10),
        next_commit in proptest::prelude::any::<bool>(),
    ) {
        let shared = shared_prop_blobs();
        let mut fx = Fixture::new();
        fx.blobs = shared.blobs.clone();
        fs::write(fx.outside.join("target.swift"), b"outside").unwrap();
        fx.sync(&shared.base_specs);
        fx.sync(&shared.base_specs);
        for d in &damage {
            apply_damage(&fx, d);
        }
        let target = if next_commit {
            &shared.next_specs
        } else {
            &shared.base_specs
        };
        fx.sync(target);

        let expected = if next_commit {
            &shared.clean_next
        } else {
            &shared.clean_base
        };
        proptest::prop_assert_eq!(&listing(&fx.root), expected);
        proptest::prop_assert_eq!(fs::read(fx.outside.join("target.swift")).unwrap(), b"outside".to_vec());

        let again = fx.sync(target);
        proptest::prop_assert_eq!(again.strays_removed, 0);
        proptest::prop_assert_eq!(again.rehydrated_files, Some(0));
    }
}
