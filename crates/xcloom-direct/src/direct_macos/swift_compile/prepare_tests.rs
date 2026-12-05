//! Staged dependency directories under `inc-mm/` and `inc-deps/` are reused only while they are
//! still complete: `.ready` alone is not trusted.
//!
//! The first two tests replay a reused macOS build VM where every build after
//! the first failed with `module map file '<target>/inc-mm/<key>/000/module.modulemap' not
//! found`: build N staged slot `000` as a symlink to
//! `dd/SourcePackages/checkouts/GRDB.swift/...`; before build N+1 the worker purged
//! `dd/SourcePackages` and restored the checkouts at `dd/SourcePackages.xcloom-checkouts`.
//! Both roots normalize to the same `@spm-checkouts/...` key, so build N+1 found the same
//! directory with `.ready` and a dangling `000`.

use super::*;
use crate::direct_macos::tests::synthetic_test_toolchain;

const MODULEMAP: &str =
    "module GRDBSQLite [system] {\n  header \"shim.h\"\n  link \"sqlite3\"\n  export *\n}\n";
const SQLITE_PKG: &str = "checkouts/GRDB.swift/Sources/GRDBSQLite";

/// A SwiftPM checkout root holding GRDB's system-library modulemap and its header; returns the
/// modulemap path.
fn checkout(sp_root: &Path) -> PathBuf {
    let dir = sp_root.join(SQLITE_PKG);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("shim.h"), "#include <sqlite3.h>\n").unwrap();
    let mm = dir.join("module.modulemap");
    fs::write(&mm, MODULEMAP).unwrap();
    mm
}

fn slot_links_to(slot_dir: &Path, want: &Path) {
    let slot = slot_dir.join("000");
    assert_eq!(fs::read_link(&slot).unwrap(), want, "000 points elsewhere");
    let text = fs::read_to_string(slot.join("module.modulemap"))
        .expect("module.modulemap must resolve through 000");
    assert_eq!(text, MODULEMAP);
    assert!(
        slot.join("shim.h").is_file(),
        "headers next to it resolve too"
    );
}

/// Why the staged directory is reused at all: the two checkout roots a reused VM switches
/// between normalize to the same key component.
#[test]
fn both_checkout_roots_normalize_to_one_inc_mm_key() {
    let td = tempfile::tempdir().unwrap();
    let dd = td.path().join("dd");
    let work_root = dd.join("direct-build");
    let cache = td.path().join("cache");
    let src = td.path().join("src");
    for d in [&work_root, &cache, &src] {
        fs::create_dir_all(d).unwrap();
    }
    let tc = synthetic_test_toolchain(td.path(), None);
    let mc = td.path().join("ModuleCache");
    let resolved = checkout(&dd.join("SourcePackages"));
    let restored = checkout(&dd.join("SourcePackages.xcloom-checkouts"));
    let build_n = DepPathNormalizer::new(&src, None, Some(&work_root), &cache, &tc, &mc);
    let build_n1 = DepPathNormalizer::new(&src, None, Some(&work_root), &cache, &tc, &mc)
        .with_source_packages_dirs(&[dd.join("SourcePackages.xcloom-checkouts")]);
    let a = build_n.normalize_search_dir(resolved.parent().unwrap());
    let b = build_n1.normalize_search_dir(restored.parent().unwrap());
    assert_eq!(a, "@spm-checkouts/GRDB.swift/Sources/GRDBSQLite");
    assert_eq!(a, b);
}

#[test]
fn a_reused_vm_build_repoints_slots_at_the_restored_checkouts() {
    let td = tempfile::tempdir().unwrap();
    let dd = td.path().join("dd");
    let slot_dir = dd.join("direct-build/targets/Debug-iphonesimulator/Ebba/inc-mm/735826b1");

    // Build N: checkouts resolved into `dd/SourcePackages`.
    let resolved = checkout(&dd.join("SourcePackages"));
    let specs = [(0usize, "module.modulemap".to_string(), &resolved, false)];
    stage_mm_slots(&slot_dir, &specs).unwrap();
    slot_links_to(&slot_dir, resolved.parent().unwrap());

    // Reused VM: the purge removes `dd/SourcePackages`; the checkouts snapshot is restored at
    // `dd/SourcePackages.xcloom-checkouts`. `dd/` with `inc-mm/<key>/.ready` is kept.
    fs::remove_dir_all(dd.join("SourcePackages")).unwrap();
    assert!(slot_dir.join(".ready").is_file());
    assert!(
        !slot_dir.join("000/module.modulemap").exists(),
        "000 dangles now"
    );
    let restored = checkout(&dd.join("SourcePackages.xcloom-checkouts"));

    // Build N+1: same key, so the same directory. It must be repointed.
    let specs = [(0usize, "module.modulemap".to_string(), &restored, false)];
    stage_mm_slots(&slot_dir, &specs).unwrap();
    slot_links_to(&slot_dir, restored.parent().unwrap());

    // Build N+2 with nothing changed keeps the directory as it is.
    let before = fs::symlink_metadata(slot_dir.join("000"))
        .unwrap()
        .modified()
        .unwrap();
    stage_mm_slots(&slot_dir, &specs).unwrap();
    let after = fs::symlink_metadata(slot_dir.join("000"))
        .unwrap()
        .modified()
        .unwrap();
    assert_eq!(before, after, "a current directory is not rebuilt");
    let leftovers: Vec<_> = fs::read_dir(slot_dir.parent().unwrap())
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
        .filter(|n| n.starts_with(".stage-") || n.starts_with(".stale-"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

/// A slot whose old target still exists is worse than a dangling one: the compiler would read
/// another worktree's (or an older checkout's) modulemap and headers without an error.
#[test]
fn a_slot_naming_an_older_checkout_that_still_exists_is_repointed() {
    let td = tempfile::tempdir().unwrap();
    let slot_dir = td.path().join("target/inc-mm/k");
    let old = checkout(&td.path().join("worktree-a/SourcePackages"));
    let new = checkout(&td.path().join("worktree-b/SourcePackages"));
    stage_mm_slots(&slot_dir, &[(0, "module.modulemap".into(), &old, false)]).unwrap();
    stage_mm_slots(&slot_dir, &[(0, "module.modulemap".into(), &new, false)]).unwrap();
    slot_links_to(&slot_dir, new.parent().unwrap());
}

/// Copied slots, `static-*` modulemap copies and `inc-deps` bundles are rebuilt when a file in
/// them is gone, and a slot that should be a copy but is a link (or the reverse) is replaced.
#[test]
fn incomplete_copies_are_rebuilt_whatever_ready_says() {
    let td = tempfile::tempdir().unwrap();
    let cache = td.path().join("cache");
    let synth = checkout(&td.path().join("direct-build/gen"));

    let slot_dir = cache.join("inc-mm/copied");
    let copied = [(0usize, "module.modulemap".to_string(), &synth, true)];
    stage_mm_slots(&slot_dir, &copied).unwrap();
    fs::remove_file(slot_dir.join("000/module.modulemap")).unwrap();
    stage_mm_slots(&slot_dir, &copied).unwrap();
    assert_eq!(
        fs::read_to_string(slot_dir.join("000/module.modulemap")).unwrap(),
        MODULEMAP
    );
    // The same modulemap now staged as a link: the copied directory is replaced by a link.
    stage_mm_slots(&slot_dir, &[(0, "module.modulemap".into(), &synth, false)]).unwrap();
    slot_links_to(&slot_dir, synth.parent().unwrap());

    let static_dir = stage_static_mm_dir(&cache, "abc", "module.modulemap", &synth).unwrap();
    assert_eq!(static_dir, cache.join("inc-mm/static-abc"));
    fs::remove_file(static_dir.join("module.modulemap")).unwrap();
    assert!(static_dir.join(".ready").is_file());
    stage_static_mm_dir(&cache, "abc", "module.modulemap", &synth).unwrap();
    assert!(static_dir.join("module.modulemap").is_file());
    assert!(static_dir.join("shim.h").is_file());

    let smod = td.path().join("Products/Dep.swiftmodule");
    fs::create_dir_all(&smod).unwrap();
    fs::write(smod.join("Dep.swiftmodule"), b"module").unwrap();
    let stat = StatHashCache::load(&cache);
    let deps = [("Dep".to_string(), smod.clone(), None)];
    let staged = stage_dep_swiftmodules(&deps, &cache, &stat).unwrap();
    let bundle = staged.staged_inc_deps_dir.unwrap();
    fs::remove_file(bundle.join("Dep.swiftmodule")).unwrap();
    let again = stage_dep_swiftmodules(&deps, &cache, &stat).unwrap();
    assert_eq!(again.staged_inc_deps_dir.as_deref(), Some(bundle.as_path()));
    assert_eq!(fs::read(bundle.join("Dep.swiftmodule")).unwrap(), b"module");
}

/// A failed fill leaves the existing directory and no stage behind.
#[test]
fn a_failed_fill_changes_nothing() {
    let td = tempfile::tempdir().unwrap();
    let dir = td.path().join("inc-mm/k");
    ensure_staged_dir(
        &dir,
        |_| true,
        |stage| Ok(fs::write(stage.join("a"), b"1")?),
    )
    .unwrap();
    let err = ensure_staged_dir(&dir, |_| false, |_| Err(anyhow::anyhow!("source vanished")))
        .unwrap_err();
    assert!(err.to_string().contains("source vanished"));
    assert_eq!(fs::read(dir.join("a")).unwrap(), b"1");
    let leftovers: Vec<_> = fs::read_dir(td.path().join("inc-mm"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(".stage-") || n.starts_with(".stale-"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}
