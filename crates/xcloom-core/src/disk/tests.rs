use super::*;
use crate::plist_ext::{write_plist_with_format, PlistFormat};
use anyhow::bail;
use plist::{Dictionary, Value as PlistValue};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

const FIXED_NOW: u64 = 1_800_000_000;
const OLD_EPOCH: u64 = FIXED_NOW - 10 * 24 * 60 * 60;
const RECENT_EPOCH: u64 = FIXED_NOW - 60 * 60;

fn set_mtime(path: &Path, epoch_secs: u64) {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
        let times = [
            libc::timespec {
                tv_sec: epoch_secs as libc::time_t,
                tv_nsec: 0,
            },
            libc::timespec {
                tv_sec: epoch_secs as libc::time_t,
                tv_nsec: 0,
            },
        ];
        let rc = unsafe { libc::utimensat(libc::AT_FDCWD, c_path.as_ptr(), times.as_ptr(), 0) };
        assert_eq!(rc, 0, "utimensat failed on {}", path.display());
    }
}

fn write_dated_file(path: &Path, data: &[u8], epoch_secs: u64) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, data).unwrap();
    set_mtime(path, epoch_secs);
}

fn set_tree_mtime(root: &Path, epoch_secs: u64) {
    if let Ok(rd) = fs::read_dir(root) {
        for ent in rd.flatten() {
            let p = ent.path();
            if let Ok(m) = fs::symlink_metadata(&p) {
                if m.file_type().is_dir() {
                    set_tree_mtime(&p, epoch_secs);
                } else if !m.file_type().is_symlink() {
                    set_mtime(&p, epoch_secs);
                }
            }
        }
    }
    set_mtime(root, epoch_secs);
}

fn write_sim_device(
    sim_devices_dir: &Path,
    udid: &str,
    name: &str,
    runtime: &str,
    state: i64,
    is_deleted: bool,
    payload_bytes: usize,
) {
    let dir = sim_devices_dir.join(udid);
    fs::create_dir_all(dir.join("data")).unwrap();
    let mut dict = Dictionary::new();
    dict.insert("UDID".into(), PlistValue::String(udid.into()));
    dict.insert("name".into(), PlistValue::String(name.into()));
    dict.insert("runtime".into(), PlistValue::String(runtime.into()));
    dict.insert("state".into(), PlistValue::Integer(state.into()));
    dict.insert("isDeleted".into(), PlistValue::Boolean(is_deleted));
    write_plist_with_format(&dir.join("device.plist"), &dict, PlistFormat::Xml).unwrap();
    fs::write(dir.join("data/disk.bin"), vec![0xAB; payload_bytes]).unwrap();
    set_tree_mtime(&dir, OLD_EPOCH);
}

#[test]
fn scans_all_eight_categories_and_renders_table_and_markdown() {
    let td = tempfile::tempdir().unwrap();
    let roots = DiskRoots::from_home(td.path());

    // 1. DerivedData (old, safe)
    let dd_old = roots.derived_data_dir.join("OldApp-aaaaaaaa");
    write_dated_file(&dd_old.join("Build/out.o"), &vec![1u8; 8192], OLD_EPOCH);
    set_tree_mtime(&dd_old, OLD_EPOCH);

    // 2. Unavailable simulator
    let unavail_udid = "11111111-1111-1111-1111-111111111111";
    write_sim_device(
        &roots.sim_devices_dir,
        unavail_udid,
        "iPhone 14",
        "com.apple.CoreSimulator.SimRuntime.iOS-16-0",
        1,
        true,
        4096,
    );

    // 3. Sim caches
    let sim_cache = roots.sim_caches_dir.join("dyld/24A123");
    write_dated_file(&sim_cache.join("cache.map"), &vec![2u8; 4096], OLD_EPOCH);
    set_tree_mtime(&sim_cache, OLD_EPOCH);

    // 4. iOS & watchOS DeviceSupport
    let ios_ds = roots.device_support_dir.join("17.5 (21F79)");
    write_dated_file(
        &ios_ds.join("Symbols/lib.dylib"),
        &vec![3u8; 4096],
        OLD_EPOCH,
    );
    let watch_ds = roots
        .device_support_dir
        .parent()
        .unwrap()
        .join("watchOS DeviceSupport/10.5 (21T576)");
    write_dated_file(
        &watch_ds.join("Symbols/w.dylib"),
        &vec![4u8; 4096],
        OLD_EPOCH,
    );

    // 5. Xcode Previews
    let prev = roots.previews_dir.join("Simulator Devices");
    write_dated_file(&prev.join("canvas.bin"), &vec![5u8; 4096], OLD_EPOCH);

    // 6. Archives (ManualReview)
    let arch = roots.archives_dir.join("2026-11-20");
    write_dated_file(
        &arch.join("Demo.xcarchive/Info.plist"),
        &vec![6u8; 4096],
        OLD_EPOCH,
    );

    // 7. SwiftPM cache + spm-snapshots
    write_dated_file(
        &roots.spm_cache_dir.join("repositories/pkg.git/pack"),
        &vec![7u8; 4096],
        OLD_EPOCH,
    );
    write_dated_file(
        &roots.xcloom_cache_dir.join("spm-snapshots/snap-1/data.tar"),
        &vec![8u8; 4096],
        OLD_EPOCH,
    );

    // 8. XCLoom CAS
    let cas_bucket = roots.xcloom_cache_dir.join("cas-l1/bucket-a");
    write_dated_file(&cas_bucket.join("blob.zst"), &vec![9u8; 4096], OLD_EPOCH);
    set_tree_mtime(&cas_bucket, OLD_EPOCH);
    let direct_bucket = roots.xcloom_cache_dir.join("direct-cas/bucket-b");
    write_dated_file(&direct_bucket.join("obj.zst"), &vec![10u8; 4096], OLD_EPOCH);
    set_tree_mtime(&direct_bucket, OLD_EPOCH);

    let mut opts = DiskScanOptions::with_roots(roots);
    opts.now_epoch_secs = Some(FIXED_NOW);
    let report = scan_developer_disk(&opts).unwrap();

    assert_eq!(report.categories.len(), 8);
    for cat_rep in &report.categories {
        assert!(cat_rep.exists, "category {} should exist", cat_rep.id);
        assert!(
            cat_rep.item_count >= 1,
            "category {} should have entries",
            cat_rep.id
        );
        assert!(
            cat_rep.logical_bytes >= 4096,
            "category {} logical bytes should be >= 4096",
            cat_rep.id
        );
    }

    let archives = report
        .categories
        .iter()
        .find(|c| c.category == DiskCategory::Archives)
        .unwrap();
    assert_eq!(archives.manual_review_count, 1);
    assert_eq!(archives.reclaimable_allocated_bytes, 0);

    let ds = report
        .categories
        .iter()
        .find(|c| c.category == DiskCategory::IosDeviceSupport)
        .unwrap();
    assert_eq!(
        ds.item_count, 2,
        "both iOS and watchOS DeviceSupport counted"
    );

    let table = render_disk_audit_table(&report);
    assert!(table.contains("Xcode DerivedData"));
    assert!(table.contains("Xcode Archives"));
    assert!(table.contains("TOTAL"));

    let md = render_disk_audit_markdown(&report);
    assert!(md.contains("# Developer Disk Audit"));
    assert!(md.contains("| Xcode DerivedData (`derived_data`) |"));
    assert!(md.contains("| **Total** |"));
}

#[test]
fn booted_simulator_is_always_protected_even_if_also_marked_unavailable() {
    let td = tempfile::tempdir().unwrap();
    let roots = DiskRoots::from_home(td.path());

    let booted_udid = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE";
    let dead_udid = "22222222-2222-2222-2222-222222222222";
    let healthy_udid = "33333333-3333-3333-3333-333333333333";

    // Even with isDeleted=true and listed in unavailable_udids, booted protection MUST win!
    write_sim_device(
        &roots.sim_devices_dir,
        booted_udid,
        "iPhone 16 Pro",
        "com.apple.CoreSimulator.SimRuntime.iOS-18-0",
        3,
        true,
        8192,
    );
    write_sim_device(
        &roots.sim_devices_dir,
        dead_udid,
        "iPhone 13 Old",
        "com.apple.CoreSimulator.SimRuntime.iOS-15-0",
        1,
        false,
        8192,
    );
    write_sim_device(
        &roots.sim_devices_dir,
        healthy_udid,
        "iPhone 16",
        "com.apple.CoreSimulator.SimRuntime.iOS-18-0",
        1,
        false,
        8192,
    );

    let mut scan = DiskScanOptions::with_roots(roots.clone());
    scan.now_epoch_secs = Some(FIXED_NOW);
    scan.booted_udids.insert(booted_udid.to_lowercase());
    scan.unavailable_udids.insert(booted_udid.into());
    scan.unavailable_udids.insert(dead_udid.into());
    scan.available_runtimes = Some(BTreeSet::from([
        "com.apple.CoreSimulator.SimRuntime.iOS-18-0".to_string(),
    ]));

    let audit = scan_developer_disk(&scan).unwrap();
    let sim_cat = audit
        .categories
        .iter()
        .find(|c| c.category == DiskCategory::SimDevicesUnavailable)
        .unwrap();
    assert_eq!(sim_cat.entries.len(), 2, "healthy shutdown sim excluded");

    let booted_entry = sim_cat
        .entries
        .iter()
        .find(|e| e.name == booted_udid)
        .expect("booted simulator entry must appear as protected");
    assert_eq!(
        booted_entry.safety,
        PruneSafety::Protected {
            reason: "simulator currently booted".to_string()
        }
    );

    let dead_entry = sim_cat
        .entries
        .iter()
        .find(|e| e.name == dead_udid)
        .expect("unavailable simulator entry");
    assert_eq!(dead_entry.safety, PruneSafety::Safe);

    // Apply safe prune: dead_udid removed, booted_udid and healthy_udid untouched!
    let mut prune_opts = DiskPruneOptions::dry_run_safe(scan);
    prune_opts.dry_run = false;
    let prune = prune_developer_disk(&prune_opts).unwrap();

    assert!(roots.sim_devices_dir.join(booted_udid).exists());
    assert!(roots.sim_devices_dir.join(healthy_udid).exists());
    assert!(!roots.sim_devices_dir.join(dead_udid).exists());
    assert_eq!(
        prune.deleted_paths,
        vec![roots.sim_devices_dir.join(dead_udid)]
    );
    assert!(prune
        .skipped_protected
        .iter()
        .any(|s| s.path == roots.sim_devices_dir.join(booted_udid)
            && s.reason == "simulator currently booted"));
}

#[test]
fn protects_active_worktrees_and_recent_derived_data_entries() {
    let td = tempfile::tempdir().unwrap();
    let roots = DiskRoots::from_home(td.path().join("home"));
    let active_wt = td.path().join("worktrees/feature-auth");
    fs::create_dir_all(&active_wt).unwrap();

    // 1. Active worktree DerivedData identified via Xcode info.plist WorkspacePath (even if old!)
    let dd_active = roots.derived_data_dir.join("MyApp-11111111");
    fs::create_dir_all(&dd_active).unwrap();
    let mut info = Dictionary::new();
    info.insert(
        "WorkspacePath".into(),
        PlistValue::String(active_wt.join("MyApp.xcworkspace").to_string_lossy().into()),
    );
    write_plist_with_format(&dd_active.join("info.plist"), &info, PlistFormat::Xml).unwrap();
    write_dated_file(&dd_active.join("Build/a.o"), &vec![1u8; 4096], OLD_EPOCH);
    set_tree_mtime(&dd_active, OLD_EPOCH);

    // 2. Recent DerivedData (< 24h)
    let dd_recent = roots.derived_data_dir.join("OtherApp-22222222");
    write_dated_file(&dd_recent.join("Build/b.o"), &vec![2u8; 4096], RECENT_EPOCH);
    set_tree_mtime(&dd_recent, RECENT_EPOCH);

    // 3. Stale unrelated DerivedData (> 24h)
    let dd_stale = roots.derived_data_dir.join("StaleApp-33333333");
    write_dated_file(&dd_stale.join("Build/c.o"), &vec![3u8; 4096], OLD_EPOCH);
    set_tree_mtime(&dd_stale, OLD_EPOCH);

    let mut scan = DiskScanOptions::with_roots(roots.clone());
    scan.now_epoch_secs = Some(FIXED_NOW);
    scan.active_worktree_roots.push(active_wt.clone());
    scan.categories = vec![DiskCategory::DerivedData];

    let audit = scan_developer_disk(&scan).unwrap();
    let dd = &audit.categories[0];
    assert_eq!(dd.safe_count, 1);
    assert_eq!(dd.protected_count, 2);

    let active_ent = dd
        .entries
        .iter()
        .find(|e| e.name == "MyApp-11111111")
        .unwrap();
    assert!(active_ent.safety.is_protected());
    assert!(active_ent
        .safety
        .reason()
        .unwrap()
        .contains("matches active worktree"));

    let recent_ent = dd
        .entries
        .iter()
        .find(|e| e.name == "OtherApp-22222222")
        .unwrap();
    assert!(recent_ent.safety.is_protected());
    assert!(recent_ent.safety.reason().unwrap().contains("24h"));

    // Dry-run leaves everything intact and reports 0 freed_bytes, > 0 would_free_bytes
    let dry = prune_developer_disk(&DiskPruneOptions::dry_run_safe(scan.clone())).unwrap();
    assert!(dry.dry_run);
    assert_eq!(dry.freed_bytes, 0);
    assert!(dry.deleted_paths.is_empty());
    assert_eq!(dry.planned_paths, vec![dd_stale.clone()]);
    assert!(dd_stale.exists());

    // Apply removes ONLY dd_stale
    let mut apply_opts = DiskPruneOptions::dry_run_safe(scan);
    apply_opts.dry_run = false;
    let applied = prune_developer_disk(&apply_opts).unwrap();
    assert!(!dd_stale.exists());
    assert!(dd_active.exists());
    assert!(dd_recent.exists());
    assert_eq!(applied.deleted_paths, vec![dd_stale]);
    assert_eq!(applied.skipped_protected.len(), 2);
    assert!(applied.errors.is_empty());
}

#[cfg(unix)]
#[test]
fn refuses_symlink_escape_during_scan_and_prune() {
    use std::os::unix::fs::symlink;

    let td = tempfile::tempdir().unwrap();
    let roots = DiskRoots::from_home(td.path().join("home"));
    let outside = td.path().join("outside-precious-data");
    fs::create_dir_all(&outside).unwrap();
    let sentinel = outside.join("important.txt");
    fs::write(&sentinel, vec![0x55; 65_536]).unwrap();

    fs::create_dir_all(&roots.derived_data_dir).unwrap();
    // Top-level symlink inside DerivedData pointing outside
    let evil_top = roots.derived_data_dir.join("EscapeApp-deadbeef");
    symlink(&outside, &evil_top).unwrap();

    // Legitimate old entry containing an internal symlink pointing outside
    let nested_entry = roots.derived_data_dir.join("NestedLink-cafebabe");
    write_dated_file(
        &nested_entry.join("Build/real.o"),
        &vec![7u8; 4096],
        OLD_EPOCH,
    );
    symlink(&outside, nested_entry.join("Build/external-link")).unwrap();
    set_mtime(&nested_entry.join("Build"), OLD_EPOCH);
    set_mtime(&nested_entry, OLD_EPOCH);

    let mut scan = DiskScanOptions::with_roots(roots.clone());
    scan.now_epoch_secs = Some(FIXED_NOW);
    scan.categories = vec![DiskCategory::DerivedData];

    let audit = scan_developer_disk(&scan).unwrap();
    let dd = &audit.categories[0];

    let top_ent = dd
        .entries
        .iter()
        .find(|e| e.name == "EscapeApp-deadbeef")
        .unwrap();
    assert!(top_ent.safety.is_protected());
    assert!(top_ent.safety.reason().unwrap().contains("symlink"));
    // Must NOT have followed symlink to count the 65KB outside file!
    assert!(
        top_ent.logical_bytes < 4096,
        "symlink scan must not follow target; got {} bytes",
        top_ent.logical_bytes
    );

    let nested_ent = dd
        .entries
        .iter()
        .find(|e| e.name == "NestedLink-cafebabe")
        .unwrap();
    assert_eq!(nested_ent.safety, PruneSafety::Safe);
    assert_eq!(nested_ent.symlink_count, 1);
    assert!(
        nested_ent.logical_bytes < 16_384,
        "internal symlink must not be followed during size walk"
    );

    // Apply prune: nested_entry deleted safely without touching `outside/important.txt`;
    // `evil_top` skipped as protected!
    let mut prune_opts = DiskPruneOptions::dry_run_safe(scan);
    prune_opts.dry_run = false;
    let report = prune_developer_disk(&prune_opts).unwrap();

    assert!(!nested_entry.exists());
    assert!(evil_top.symlink_metadata().is_ok());
    assert!(
        sentinel.exists(),
        "outside sentinel file MUST remain untouched"
    );
    assert_eq!(fs::read(&sentinel).unwrap().len(), 65_536);
    assert!(report
        .skipped_protected
        .iter()
        .any(|s| s.path == evil_top && s.reason.contains("symlink")));

    // Direct confinement helper must reject `..`, root itself, and symlinks
    assert!(verify_confined_no_symlink(
        &roots.derived_data_dir,
        &roots.derived_data_dir.join("../outside-precious-data")
    )
    .is_err());
    assert!(verify_confined_no_symlink(&roots.derived_data_dir, &roots.derived_data_dir).is_err());
    assert!(verify_confined_no_symlink(&roots.derived_data_dir, &evil_top).is_err());
}

#[test]
fn archives_manual_review_never_deleted_by_safe_prune_only_explicit_opt_in() {
    let td = tempfile::tempdir().unwrap();
    let roots = DiskRoots::from_home(td.path());
    let arch = roots.archives_dir.join("2026-10-01");
    write_dated_file(
        &arch.join("Release.xcarchive/Info.plist"),
        b"plist",
        OLD_EPOCH,
    );
    set_tree_mtime(&arch, OLD_EPOCH);

    let mut scan = DiskScanOptions::with_roots(roots);
    scan.now_epoch_secs = Some(FIXED_NOW);

    // 1. prune --safe --apply must skip Archives
    let mut safe_apply = DiskPruneOptions::dry_run_safe(scan.clone());
    safe_apply.dry_run = false;
    let rep1 = prune_developer_disk(&safe_apply).unwrap();
    assert!(arch.exists());
    assert!(rep1.deleted_paths.is_empty());
    assert!(rep1
        .skipped_protected
        .iter()
        .any(|s| s.category == DiskCategory::Archives));

    // 2. prune --apply with safe_only=false but NO explicit archives category still skips Archives
    let mut unsafe_no_cat = DiskPruneOptions::dry_run_safe(scan.clone());
    unsafe_no_cat.dry_run = false;
    unsafe_no_cat.safe_only = false;
    let rep2 = prune_developer_disk(&unsafe_no_cat).unwrap();
    assert!(arch.exists());
    assert!(rep2.deleted_paths.is_empty());

    // 3. prune --apply with safe_only=false AND explicit category=["archives"] deletes it
    let mut explicit_opt_in = DiskPruneOptions::dry_run_safe(scan);
    explicit_opt_in.dry_run = false;
    explicit_opt_in.safe_only = false;
    explicit_opt_in.categories = vec!["archives".into()];
    let rep3 = prune_developer_disk(&explicit_opt_in).unwrap();
    assert!(!arch.exists());
    assert_eq!(rep3.deleted_paths, vec![arch]);
}

#[test]
fn older_than_days_filters_recent_entries() {
    let td = tempfile::tempdir().unwrap();
    let roots = DiskRoots::from_home(td.path());
    let two_days_ago = FIXED_NOW - 2 * 24 * 60 * 60;
    let thirty_days_ago = FIXED_NOW - 30 * 24 * 60 * 60;

    let recent_cache = roots.sim_caches_dir.join("dyld-recent");
    write_dated_file(&recent_cache.join("a.bin"), &vec![1u8; 4096], two_days_ago);
    set_tree_mtime(&recent_cache, two_days_ago);

    let old_cache = roots.sim_caches_dir.join("dyld-old");
    write_dated_file(&old_cache.join("b.bin"), &vec![2u8; 4096], thirty_days_ago);
    set_tree_mtime(&old_cache, thirty_days_ago);

    let mut scan = DiskScanOptions::with_roots(roots);
    scan.now_epoch_secs = Some(FIXED_NOW);
    scan.categories = vec![DiskCategory::SimCaches];

    let mut prune_opts = DiskPruneOptions::dry_run_safe(scan);
    prune_opts.dry_run = false;
    prune_opts.older_than_days = Some(7);

    let rep = prune_developer_disk(&prune_opts).unwrap();
    assert!(!old_cache.exists());
    assert!(recent_cache.exists());
    assert_eq!(rep.deleted_paths, vec![old_cache]);
    assert!(rep
        .skipped_protected
        .iter()
        .any(|s| s.path == recent_cache && s.reason.contains("--older-than-days 7")));
}

#[test]
fn parses_real_simctl_devices_json_inventory() {
    let raw = r#"{
      "devices": {
        "com.apple.CoreSimulator.SimRuntime.iOS-18-2": [
          {
            "udid": "aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb",
            "name": "iPhone 16 Pro",
            "state": "Booted",
            "isAvailable": true
          },
          {
            "udid": "cccccccc-1111-2222-3333-dddddddddddd",
            "name": "iPhone 16",
            "state": "Shutdown",
            "isAvailable": true
          }
        ],
        "com.apple.CoreSimulator.SimRuntime.iOS-16-4": [
          {
            "udid": "eeeeeeee-1111-2222-3333-ffffffffffff",
            "name": "iPhone 14",
            "state": "Shutdown",
            "isAvailable": false,
            "availabilityError": "runtime profile not found"
          }
        ]
      }
    }"#;
    let inv = parse_simctl_devices_json(raw).unwrap();
    assert!(inv
        .booted_udids
        .contains("AAAAAAAA-1111-2222-3333-BBBBBBBBBBBB"));
    assert!(inv
        .unavailable_udids
        .contains("EEEEEEEE-1111-2222-3333-FFFFFFFFFFFF"));
    assert!(inv
        .available_runtimes
        .contains("com.apple.CoreSimulator.SimRuntime.iOS-18-2"));
    assert!(!inv
        .available_runtimes
        .contains("com.apple.CoreSimulator.SimRuntime.iOS-16-4"));
}

#[cfg(unix)]
#[test]
fn reports_logical_and_allocated_bytes_honestly_for_sparse_files() {
    let td = tempfile::tempdir().unwrap();
    let roots = DiskRoots::from_home(td.path());
    let sparse_dir = roots.sim_caches_dir.join("sparse-bundle");
    fs::create_dir_all(&sparse_dir).unwrap();
    let sparse_file = sparse_dir.join("disk.img");
    let f = fs::File::create(&sparse_file).unwrap();
    f.set_len(2 * 1024 * 1024).unwrap();
    drop(f);
    set_tree_mtime(&sparse_dir, OLD_EPOCH);

    let mut scan = DiskScanOptions::with_roots(roots);
    scan.now_epoch_secs = Some(FIXED_NOW);
    scan.categories = vec![DiskCategory::SimCaches];
    let audit = scan_developer_disk(&scan).unwrap();
    let ent = &audit.categories[0].entries[0];
    assert_eq!(ent.logical_bytes, 2 * 1024 * 1024);
    assert!(
        ent.allocated_bytes < ent.logical_bytes,
        "sparse file allocated_bytes ({}) should be smaller than logical_bytes ({})",
        ent.allocated_bytes,
        ent.logical_bytes
    );
}

#[cfg(unix)]
#[test]
fn skips_symlink_category_root_protects_booted_preview_sim_and_rejects_unknown_category() {
    use std::os::unix::fs::symlink;

    let td = tempfile::tempdir().unwrap();
    let roots = DiskRoots::from_home(td.path().join("home"));
    let outside = td.path().join("outside-caches");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("keep.bin"), vec![1u8; 4096]).unwrap();

    fs::create_dir_all(roots.sim_caches_dir.parent().unwrap()).unwrap();
    symlink(&outside, &roots.sim_caches_dir).unwrap();

    let preview_booted = "99999999-8888-7777-6666-555555555555";
    write_dated_file(
        &roots
            .previews_dir
            .join("Simulator Devices")
            .join(preview_booted)
            .join("data.bin"),
        &vec![2u8; 4096],
        OLD_EPOCH,
    );

    let mut scan = DiskScanOptions::with_roots(roots.clone());
    scan.now_epoch_secs = Some(FIXED_NOW);
    scan.booted_udids.insert(preview_booted.into());
    scan.categories = vec![DiskCategory::SimCaches, DiskCategory::XcodePreviews];

    let audit = scan_developer_disk(&scan).unwrap();
    assert!(
        audit
            .warnings
            .iter()
            .any(|w| w.contains("sim_caches") && w.contains("is a symlink")),
        "expected warning for symlink category root: {:?}",
        audit.warnings
    );
    let sim_caches = audit
        .categories
        .iter()
        .find(|c| c.category == DiskCategory::SimCaches)
        .unwrap();
    assert!(!sim_caches.exists);
    assert!(sim_caches.entries.is_empty());

    let previews = audit
        .categories
        .iter()
        .find(|c| c.category == DiskCategory::XcodePreviews)
        .unwrap();
    assert_eq!(previews.protected_count, 1);
    assert_eq!(
        previews.entries[0].safety,
        PruneSafety::Protected {
            reason: "preview simulator currently booted".to_string()
        }
    );

    // Unknown category must fail explicitly rather than silently skipping
    let mut bad_prune = DiskPruneOptions::dry_run_safe(scan);
    bad_prune.categories = vec!["not_a_real_category".into()];
    assert!(prune_developer_disk(&bad_prune).is_err());

    // Ensure roots stayed unchanged and outside untouched
    roots.sim_caches_dir.symlink_metadata().unwrap();
    assert!(outside.join("keep.bin").exists());
}

#[test]
fn protects_preview_device_plist_booted_state_and_recent_previews_sim_caches_device_support() {
    let td = tempfile::tempdir().unwrap();
    let roots = DiskRoots::from_home(td.path());

    // 1. Preview simulator marked state=3 (Booted) in device.plist must be protected even
    //    when booted_udids is empty!
    let preview_devices = roots.previews_dir.join("Simulator Devices");
    let preview_udid = "77777777-6666-5555-4444-333333333333";
    write_sim_device(
        &preview_devices,
        preview_udid,
        "iPhone 16 Preview",
        "com.apple.CoreSimulator.SimRuntime.iOS-18-0",
        3,
        false,
        4096,
    );
    set_tree_mtime(&preview_devices, OLD_EPOCH);

    // 2. Recent Xcode Previews entry (< 24h) is protected by protect_recent_secs
    let recent_preview_cache = roots.previews_dir.join("PreviewCacheRecent");
    write_dated_file(
        &recent_preview_cache.join("canvas.bin"),
        &vec![1u8; 4096],
        RECENT_EPOCH,
    );
    set_tree_mtime(&recent_preview_cache, RECENT_EPOCH);

    // 3. Recent & old SimCaches + DeviceSupport
    let recent_sim_cache = roots.sim_caches_dir.join("dyld-recent");
    write_dated_file(
        &recent_sim_cache.join("cache.bin"),
        &vec![2u8; 4096],
        RECENT_EPOCH,
    );
    set_tree_mtime(&recent_sim_cache, RECENT_EPOCH);

    let old_sim_cache = roots.sim_caches_dir.join("dyld-old");
    write_dated_file(
        &old_sim_cache.join("cache.bin"),
        &vec![3u8; 4096],
        OLD_EPOCH,
    );
    set_tree_mtime(&old_sim_cache, OLD_EPOCH);

    let recent_ds = roots.device_support_dir.join("18.2 (22C150)");
    write_dated_file(
        &recent_ds.join("Symbols/lib.dylib"),
        &vec![4u8; 4096],
        RECENT_EPOCH,
    );
    set_tree_mtime(&recent_ds, RECENT_EPOCH);

    let old_ds = roots.device_support_dir.join("16.0 (20A362)");
    write_dated_file(
        &old_ds.join("Symbols/lib.dylib"),
        &vec![5u8; 4096],
        OLD_EPOCH,
    );
    set_tree_mtime(&old_ds, OLD_EPOCH);

    let mut scan = DiskScanOptions::with_roots(roots.clone());
    scan.now_epoch_secs = Some(FIXED_NOW);
    scan.categories = vec![
        DiskCategory::XcodePreviews,
        DiskCategory::SimCaches,
        DiskCategory::IosDeviceSupport,
    ];
    let audit = scan_developer_disk(&scan).unwrap();

    let previews = audit
        .categories
        .iter()
        .find(|c| c.category == DiskCategory::XcodePreviews)
        .unwrap();
    let booted_prev = previews
        .entries
        .iter()
        .find(|e| e.name == "Simulator Devices")
        .unwrap();
    assert_eq!(
        booted_prev.safety,
        PruneSafety::Protected {
            reason: "preview simulator currently booted".to_string()
        }
    );
    let recent_prev = previews
        .entries
        .iter()
        .find(|e| e.name == "PreviewCacheRecent")
        .unwrap();
    assert!(recent_prev.safety.is_protected());
    assert!(recent_prev.safety.reason().unwrap().contains("24h"));

    let sim_caches = audit
        .categories
        .iter()
        .find(|c| c.category == DiskCategory::SimCaches)
        .unwrap();
    assert!(sim_caches
        .entries
        .iter()
        .find(|e| e.name == "dyld-recent")
        .unwrap()
        .safety
        .is_protected());
    assert_eq!(
        sim_caches
            .entries
            .iter()
            .find(|e| e.name == "dyld-old")
            .unwrap()
            .safety,
        PruneSafety::Safe
    );

    let ds = audit
        .categories
        .iter()
        .find(|c| c.category == DiskCategory::IosDeviceSupport)
        .unwrap();
    assert!(ds
        .entries
        .iter()
        .find(|e| e.name == "18.2 (22C150)")
        .unwrap()
        .safety
        .is_protected());
    assert_eq!(
        ds.entries
            .iter()
            .find(|e| e.name == "16.0 (20A362)")
            .unwrap()
            .safety,
        PruneSafety::Safe
    );

    // When any simulator is booted, even old SimCaches must be protected.
    let mut booted_scan = scan.clone();
    booted_scan
        .booted_udids
        .insert("AAAAAAAA-1111-2222-3333-BBBBBBBBBBBB".into());
    let booted_audit = scan_developer_disk(&booted_scan).unwrap();
    let booted_caches = booted_audit
        .categories
        .iter()
        .find(|c| c.category == DiskCategory::SimCaches)
        .unwrap();
    assert_eq!(booted_caches.safe_count, 0);
    assert_eq!(booted_caches.protected_count, 2);
}

#[test]
fn simctl_probe_failure_fails_safe_protecting_previews_sim_devices_and_caches() {
    let td = tempfile::tempdir().unwrap();
    let roots = DiskRoots::from_home(td.path());

    let old_prev = roots.previews_dir.join("Simulator Devices");
    write_dated_file(&old_prev.join("canvas.bin"), &vec![1u8; 4096], OLD_EPOCH);
    set_tree_mtime(&old_prev, OLD_EPOCH);

    let unavail_udid = "44444444-3333-2222-1111-000000000000";
    write_sim_device(
        &roots.sim_devices_dir,
        unavail_udid,
        "iPhone Old",
        "com.apple.CoreSimulator.SimRuntime.iOS-16-0",
        1,
        true,
        4096,
    );

    let old_cache = roots.sim_caches_dir.join("dyld-old");
    write_dated_file(&old_cache.join("cache.bin"), &vec![2u8; 4096], OLD_EPOCH);
    set_tree_mtime(&old_cache, OLD_EPOCH);

    let mut scan = DiskScanOptions::with_roots(roots);
    scan.now_epoch_secs = Some(FIXED_NOW);
    scan.query_simctl = true;
    scan.categories = vec![
        DiskCategory::XcodePreviews,
        DiskCategory::SimDevicesUnavailable,
        DiskCategory::SimCaches,
    ];

    let report =
        scan_developer_disk_with_probe(&scan, || bail!("simctl timed out after 10s")).unwrap();
    assert!(report
        .warnings
        .iter()
        .any(|w| w.contains("fail-safe simulator protection active")));
    for cat in &report.categories {
        assert_eq!(
            cat.safe_count, 0,
            "category {} must have 0 Safe entries when simctl probe fails",
            cat.id
        );
        assert!(
            cat.protected_count >= 1,
            "category {} must mark entries Protected when simctl probe fails",
            cat.id
        );
        assert!(cat.entries.iter().all(|e| e
            .safety
            .reason()
            .is_some_and(|r| r.contains("simctl probe unavailable"))));
    }
}

#[cfg(unix)]
#[test]
fn scans_symlinked_derived_data_root_read_only_without_deleting_target_or_following_inner_symlinks()
{
    use std::os::unix::fs::symlink;

    let td = tempfile::tempdir().unwrap();
    let roots = DiskRoots::from_home(td.path().join("home"));
    let external_dd = td.path().join("external-drive/DerivedData");
    let outside_secret = td.path().join("outside-secret");
    fs::create_dir_all(&external_dd).unwrap();
    fs::create_dir_all(&outside_secret).unwrap();
    fs::write(outside_secret.join("secret.bin"), vec![0x99; 65_536]).unwrap();

    let app_dd = external_dd.join("DemoApp-deadbeef");
    write_dated_file(&app_dd.join("Build/a.o"), &vec![0xAA; 8192], OLD_EPOCH);
    symlink(&outside_secret, app_dd.join("Build/link-outside")).unwrap();
    set_tree_mtime(&app_dd, OLD_EPOCH);

    fs::create_dir_all(roots.derived_data_dir.parent().unwrap()).unwrap();
    symlink(&external_dd, &roots.derived_data_dir).unwrap();

    let mut scan = DiskScanOptions::with_roots(roots.clone());
    scan.now_epoch_secs = Some(FIXED_NOW);
    scan.categories = vec![DiskCategory::DerivedData];

    let audit = scan_developer_disk(&scan).unwrap();
    let dd = &audit.categories[0];
    assert!(
        dd.exists,
        "symlinked DerivedData root should report exists=true"
    );
    assert_eq!(dd.item_count, 1);
    assert_eq!(dd.safe_count, 0);
    assert_eq!(dd.protected_count, 1);
    assert!(dd.logical_bytes >= 8192);
    assert!(
        dd.logical_bytes < 32_768,
        "inner symlink must not be followed during scan; got {} bytes",
        dd.logical_bytes
    );
    assert!(dd.entries[0].safety.is_protected());
    assert!(audit
        .warnings
        .iter()
        .any(|w| w.contains("derived_data") && w.contains("read-only")));

    // Apply prune must NEVER delete symlink, target dir, or entries inside target dir!
    let mut prune_opts = DiskPruneOptions::dry_run_safe(scan);
    prune_opts.dry_run = false;
    let prune = prune_developer_disk(&prune_opts).unwrap();
    assert!(prune.deleted_paths.is_empty());
    assert!(prune.planned_paths.is_empty());
    assert!(roots.derived_data_dir.symlink_metadata().is_ok());
    assert!(app_dd.join("Build/a.o").is_file());
    assert!(outside_secret.join("secret.bin").is_file());

    // Direct removal helper still refuses top-level symlinks.
    assert!(remove_dir_tree_no_follow(&roots.derived_data_dir).is_err());
    assert!(app_dd.join("Build/a.o").is_file());
}

#[test]
fn unreadable_device_plist_with_uuid_in_simctl_is_never_orphaned_or_deleted() {
    let td = tempfile::tempdir().unwrap();
    let roots = DiskRoots::from_home(td.path());

    let known_corrupt_udid = "11111111-2222-3333-4444-555555555555";
    let unknown_corrupt_udid = "66666666-7777-8888-9999-AAAAAAAAAAAA";
    for udid in [known_corrupt_udid, unknown_corrupt_udid] {
        let dir = roots.sim_devices_dir.join(udid);
        write_dated_file(
            &dir.join("device.plist"),
            b"<<<not valid plist>>>",
            OLD_EPOCH,
        );
        write_dated_file(&dir.join("data/app.bin"), &vec![0xCD; 4096], OLD_EPOCH);
        set_tree_mtime(&dir, OLD_EPOCH);
    }

    let mut scan = DiskScanOptions::with_roots(roots.clone());
    scan.now_epoch_secs = Some(FIXED_NOW);
    scan.query_simctl = true;
    scan.categories = vec![DiskCategory::SimDevicesUnavailable];

    let simctl_json = format!(
        r#"{{
          "devices": {{
            "com.apple.CoreSimulator.SimRuntime.iOS-18-2": [
              {{
                "udid": "{known_corrupt_udid}",
                "name": "iPhone 16 Pro",
                "state": "Shutdown",
                "isAvailable": true
              }}
            ]
          }}
        }}"#
    );
    let inv = parse_simctl_devices_json(&simctl_json).unwrap();
    assert!(inv.known_udids.contains(known_corrupt_udid));

    let audit = scan_developer_disk_with_probe(&scan, || Ok(inv.clone())).unwrap();
    let sim_cat = &audit.categories[0];
    assert!(
        sim_cat.entries.is_empty(),
        "unreadable/corrupt device.plist must NEVER be classified as an orphan: {:?}",
        sim_cat.entries
    );

    let mut prune_opts = DiskPruneOptions::dry_run_safe(scan);
    prune_opts.dry_run = false;
    let prune = prune_developer_disk_with_probe(&prune_opts, || Ok(inv)).unwrap();
    assert!(prune.deleted_paths.is_empty());
    assert!(roots.sim_devices_dir.join(known_corrupt_udid).is_dir());
    assert!(roots.sim_devices_dir.join(unknown_corrupt_udid).is_dir());
}

#[test]
fn simctl_failure_and_empty_runtimes_fail_safe_with_zero_orphans_or_false_unavailables() {
    let td = tempfile::tempdir().unwrap();
    let roots = DiskRoots::from_home(td.path());

    // 1. Stale UUID dir missing device.plist + healthy simulator with valid device.plist.
    let orphan_candidate = "AAAAAAAA-1111-2222-3333-444444444444";
    let orphan_dir = roots.sim_devices_dir.join(orphan_candidate);
    write_dated_file(
        &orphan_dir.join("data/disk.bin"),
        &vec![1u8; 4096],
        OLD_EPOCH,
    );
    set_tree_mtime(&orphan_dir, OLD_EPOCH);

    let healthy_udid = "BBBBBBBB-1111-2222-3333-444444444444";
    write_sim_device(
        &roots.sim_devices_dir,
        healthy_udid,
        "iPhone 16",
        "com.apple.CoreSimulator.SimRuntime.iOS-18-2",
        1,
        false,
        4096,
    );

    let mut scan = DiskScanOptions::with_roots(roots.clone());
    scan.now_epoch_secs = Some(FIXED_NOW);
    scan.query_simctl = true;
    scan.categories = vec![DiskCategory::SimDevicesUnavailable];

    // (a) simctl query failure -> 0 orphans (fail-safe) and healthy device untouched.
    let failed_audit =
        scan_developer_disk_with_probe(&scan, || bail!("simctl unavailable")).unwrap();
    assert!(
        failed_audit.categories[0].entries.is_empty(),
        "simctl failure must produce 0 orphan entries, got: {:?}",
        failed_audit.categories[0].entries
    );
    let mut prune_fail = DiskPruneOptions::dry_run_safe(scan.clone());
    prune_fail.dry_run = false;
    let prune_res =
        prune_developer_disk_with_probe(&prune_fail, || bail!("simctl unavailable")).unwrap();
    assert!(prune_res.deleted_paths.is_empty());
    assert!(orphan_dir.is_dir());
    assert!(roots.sim_devices_dir.join(healthy_udid).is_dir());

    // (b) When `simctl list runtimes -j` returns empty (available_runtimes = Some({})),
    //     healthy devices must NEVER be mass-flagged as belonging to an unavailable runtime.
    let mut empty_rt_scan = DiskScanOptions::with_roots(roots.clone());
    empty_rt_scan.now_epoch_secs = Some(FIXED_NOW);
    empty_rt_scan.available_runtimes = Some(BTreeSet::new());
    empty_rt_scan.categories = vec![DiskCategory::SimDevicesUnavailable];
    let empty_rt_audit = scan_developer_disk(&empty_rt_scan).unwrap();
    assert!(
        empty_rt_audit.categories[0].entries.is_empty(),
        "empty available_runtimes must not treat every device as unavailable: {:?}",
        empty_rt_audit.categories[0].entries
    );

    // Also check parse_simctl_runtimes_json ignores unavailable runtimes and handles empty list.
    assert!(parse_simctl_runtimes_json(r#"{"runtimes":[]}"#)
        .unwrap()
        .is_empty());
    let parsed_rts = parse_simctl_runtimes_json(
        r#"{
          "runtimes": [
            {"identifier": "com.apple.CoreSimulator.SimRuntime.iOS-18-2", "isAvailable": true},
            {"identifier": "com.apple.CoreSimulator.SimRuntime.iOS-16-0", "isAvailable": false}
          ]
        }"#,
    )
    .unwrap();
    assert_eq!(
        parsed_rts,
        BTreeSet::from(["com.apple.CoreSimulator.SimRuntime.iOS-18-2".to_string()])
    );
}

#[test]
fn orphan_age_guard_protects_fresh_uuid_dir_and_reports_stale_unreferenced_orphan() {
    let td = tempfile::tempdir().unwrap();
    let roots = DiskRoots::from_home(td.path());

    let healthy_udid = "10000000-0000-0000-0000-000000000001";
    let known_no_plist_udid = "20000000-0000-0000-0000-000000000002";
    let fresh_orphan_udid = "30000000-0000-0000-0000-000000000003";
    let stale_orphan_udid = "40000000-0000-0000-0000-000000000004";

    write_sim_device(
        &roots.sim_devices_dir,
        healthy_udid,
        "iPhone 16 Pro",
        "com.apple.CoreSimulator.SimRuntime.iOS-18-2",
        1,
        false,
        4096,
    );

    // Missing device.plist, old mtime, BUT present in simctl list devices -j -> NOT orphaned!
    let known_dir = roots.sim_devices_dir.join(known_no_plist_udid);
    write_dated_file(
        &known_dir.join("data/disk.bin"),
        &vec![1u8; 4096],
        OLD_EPOCH,
    );
    set_tree_mtime(&known_dir, OLD_EPOCH);

    // Missing device.plist, absent from simctl, modified 10 min ago (< 1h guard) -> NOT orphaned!
    let ten_mins_ago = FIXED_NOW - 10 * 60;
    let fresh_dir = roots.sim_devices_dir.join(fresh_orphan_udid);
    write_dated_file(
        &fresh_dir.join("data/disk.bin"),
        &vec![2u8; 4096],
        ten_mins_ago,
    );
    set_tree_mtime(&fresh_dir, ten_mins_ago);

    // Missing device.plist, absent from simctl, modified 2h ago (> 1h guard) -> genuinely orphaned!
    let two_hours_ago = FIXED_NOW - 2 * 60 * 60;
    let stale_dir = roots.sim_devices_dir.join(stale_orphan_udid);
    write_dated_file(
        &stale_dir.join("data/disk.bin"),
        &vec![3u8; 4096],
        two_hours_ago,
    );
    set_tree_mtime(&stale_dir, two_hours_ago);

    let simctl_json = format!(
        r#"{{
          "devices": {{
            "com.apple.CoreSimulator.SimRuntime.iOS-18-2": [
              {{"udid": "{healthy_udid}", "name": "iPhone 16 Pro", "state": "Shutdown", "isAvailable": true}},
              {{"udid": "{known_no_plist_udid}", "name": "iPhone Creating", "state": "Creating", "isAvailable": true}}
            ]
          }}
        }}"#
    );
    let inv = parse_simctl_devices_json(&simctl_json).unwrap();

    let mut scan = DiskScanOptions::with_roots(roots.clone());
    scan.now_epoch_secs = Some(FIXED_NOW);
    scan.query_simctl = true;
    scan.categories = vec![DiskCategory::SimDevicesUnavailable];

    let audit = scan_developer_disk_with_probe(&scan, || Ok(inv.clone())).unwrap();
    let sim_cat = &audit.categories[0];
    assert_eq!(
        sim_cat.entries.len(),
        1,
        "expected ONLY stale unreferenced orphan; got: {:?}",
        sim_cat.entries
    );
    assert_eq!(sim_cat.entries[0].name, stale_orphan_udid);
    assert_eq!(sim_cat.entries[0].safety, PruneSafety::Safe);
    assert!(sim_cat.entries[0]
        .note
        .as_deref()
        .is_some_and(|n| n.contains("absent from simctl")));

    // Apply prune removes ONLY the genuinely stale unreferenced orphan.
    let mut prune_opts = DiskPruneOptions::dry_run_safe(scan);
    prune_opts.dry_run = false;
    let prune = prune_developer_disk_with_probe(&prune_opts, || Ok(inv)).unwrap();
    assert_eq!(prune.deleted_paths, vec![stale_dir.clone()]);
    assert!(!stale_dir.exists());
    assert!(fresh_dir.is_dir());
    assert!(known_dir.is_dir());
    assert!(roots.sim_devices_dir.join(healthy_udid).is_dir());
}

#[test]
fn unavailable_known_sim_is_caution_and_empty_simctl_with_valid_plists_fails_safe() {
    let td = tempfile::tempdir().unwrap();
    let roots = DiskRoots::from_home(td.path());

    let unmounted_udid = "50000000-0000-0000-0000-000000000001";
    let missing_plist_udid = "50000000-0000-0000-0000-000000000002";
    write_sim_device(
        &roots.sim_devices_dir,
        unmounted_udid,
        "iPhone Other Xcode",
        "com.apple.CoreSimulator.SimRuntime.iOS-26-0",
        1,
        false,
        4096,
    );

    let mut scan = DiskScanOptions::with_roots(roots.clone());
    scan.now_epoch_secs = Some(FIXED_NOW);
    scan.query_simctl = true;
    scan.categories = vec![DiskCategory::SimDevicesUnavailable];

    // 1. Known device marked `isAvailable: false` by simctl (e.g. unmounted runtime / other Xcode)
    //    is downgraded to `PruneSafety::Caution` and NEVER deleted by `prune --safe --apply`.
    let unmounted_json = format!(
        r#"{{"devices":{{"com.apple.CoreSimulator.SimRuntime.iOS-26-0":[{{"udid":"{unmounted_udid}","name":"iPhone Other Xcode","state":"Shutdown","isAvailable":false}}]}}}}"#
    );
    let inv_unmounted = parse_simctl_devices_json(&unmounted_json).unwrap();
    let audit1 = scan_developer_disk_with_probe(&scan, || Ok(inv_unmounted.clone())).unwrap();
    let unmounted_ent = audit1.categories[0]
        .entries
        .iter()
        .find(|e| e.name == unmounted_udid)
        .expect("unavailable known device reported");
    assert!(
        unmounted_ent.safety.is_caution(),
        "got: {:?}",
        unmounted_ent.safety
    );
    assert_eq!(audit1.categories[0].caution_count, 1);

    let mut safe_prune = DiskPruneOptions::dry_run_safe(scan.clone());
    safe_prune.dry_run = false;
    let pruned1 = prune_developer_disk_with_probe(&safe_prune, || Ok(inv_unmounted)).unwrap();
    assert!(pruned1.deleted_paths.is_empty());
    assert!(
        roots.sim_devices_dir.join(unmounted_udid).is_dir(),
        "Caution simulator MUST survive prune --safe --apply"
    );
    assert!(pruned1
        .skipped_protected
        .iter()
        .any(|s| s.path == roots.sim_devices_dir.join(unmounted_udid)));

    // 2. Empty `simctl list devices -j` (`{"devices":{}}`) while valid `device.plist` exists
    //    on disk triggers fail-safe `simctl_probe_failed` -> 0 orphans classified/deleted.
    let missing_dir = roots.sim_devices_dir.join(missing_plist_udid);
    write_dated_file(
        &missing_dir.join("data/disk.bin"),
        &vec![1u8; 4096],
        OLD_EPOCH,
    );
    set_tree_mtime(&missing_dir, OLD_EPOCH);

    let empty_inv = parse_simctl_devices_json(r#"{"devices":{}}"#).unwrap();
    let audit2 = scan_developer_disk_with_probe(&scan, || Ok(empty_inv.clone())).unwrap();
    assert!(audit2
        .warnings
        .iter()
        .any(|w| w.contains("simctl returned 0 devices")));
    assert!(
        audit2.categories[0].entries.is_empty(),
        "empty simctl with valid on-disk plists must classify 0 orphans: {:?}",
        audit2.categories[0].entries
    );
    let pruned2 = prune_developer_disk_with_probe(&safe_prune, || Ok(empty_inv)).unwrap();
    assert!(pruned2.deleted_paths.is_empty());
    assert!(missing_dir.is_dir());
}
