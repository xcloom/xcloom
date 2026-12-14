use super::spm::SPM_HASH_MARKER;
use super::{
    activity_lock_path, client_direct_cas_roots, collect_orphan_derived_data,
    coverage_or_test_reason, env_fingerprint, gc_direct_cas_at, is_complete_spm_snapshot,
    mark_derived_data_owner, mark_source_packages_verified, maybe_auto_gc, package_resolved_path,
    path_spellings, plan_local_cache, plugin_cas_path, prefix_mappings, publish_source_packages,
    seed_source_packages, spm_snapshot_key, spm_store_dir, stable_build_env, stable_cas_socket,
    write_lldb_source_map, ActivityLock, CachePolicy, LocalCacheInputs, LocalCacheSession,
    PrefixMapMode, AUTO_GC_INTERVAL, CHILD_PROCESS_GATE, ENV_BUILD_ENV, ENV_BUILD_ENV_PASS,
    ENV_CAS_MAX_GB, ENV_FIX_PRIORS, ENV_PREFIX_MAP, ENV_SHARED_SPM, VIRTUAL_WORKTREE_ROOT,
};
use serde_json::json;
use std::collections::{HashMap, HashMap as Map};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

fn policy(pairs: &[(&str, &str)]) -> CachePolicy {
    let m: Map<String, String> = pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    CachePolicy::from_lookup(|k| m.get(k).cloned())
}

#[test]
fn policy_defaults_are_shared_mapped_stable_and_bounded() {
    let p = policy(&[]);
    assert_eq!(p.prefix_map, PrefixMapMode::Auto);
    assert!(p.shared_spm && p.shared_modules && p.stable_env);
    assert!(p.fix_priors, "swift priors fix must default ON");
    assert_eq!(p.cas_max_bytes, 20 * 1024 * 1024 * 1024);
    assert_eq!(p.cas_max_age_days, 30);
    let q = policy(&[
        (ENV_PREFIX_MAP, "off"),
        (ENV_SHARED_SPM, "0"),
        (ENV_FIX_PRIORS, "off"),
        (ENV_BUILD_ENV, "inherit"),
        (ENV_CAS_MAX_GB, "0"),
        (ENV_BUILD_ENV_PASS, "FOO, BAR"),
    ]);
    assert_eq!(q.prefix_map, PrefixMapMode::Off);
    assert!(!q.shared_spm && !q.stable_env);
    assert!(!q.fix_priors);
    assert!(policy(&[(ENV_FIX_PRIORS, "on")]).fix_priors);
    assert!(policy(&[(ENV_FIX_PRIORS, "1")]).fix_priors);
    assert!(policy(&[(ENV_FIX_PRIORS, "true")]).fix_priors);
    assert!(policy(&[(ENV_FIX_PRIORS, "yes")]).fix_priors);
    assert!(!policy(&[(ENV_FIX_PRIORS, "off")]).fix_priors);
    assert!(!policy(&[(ENV_FIX_PRIORS, "0")]).fix_priors);
    assert!(!policy(&[(ENV_FIX_PRIORS, "false")]).fix_priors);
    assert!(!policy(&[(ENV_FIX_PRIORS, "no")]).fix_priors);
    assert_eq!(q.cas_max_bytes, 0);
    assert_eq!(q.env_pass, vec!["FOO".to_string(), "BAR".to_string()]);
}

#[test]
fn coverage_and_test_requests_are_detected() {
    assert!(coverage_or_test_reason(["ENABLE_CODE_COVERAGE=YES"]).is_some());
    assert!(coverage_or_test_reason(["CLANG_COVERAGE_MAPPING[sdk=*]=yes"]).is_some());
    assert!(coverage_or_test_reason(["-enableCodeCoverage", "YES"]).is_some());
    assert!(coverage_or_test_reason(["build-for-testing"]).is_some());
    assert!(coverage_or_test_reason([
        "OTHER_SWIFT_FLAGS=-profile-generate -profile-coverage-mapping"
    ])
    .is_some());
    assert!(coverage_or_test_reason([
        "ENABLE_CODE_COVERAGE=NO",
        "-enableCodeCoverage",
        "NO",
        "build"
    ])
    .is_none());
}

#[test]
fn path_spellings_cover_private_aliases_longest_first() {
    let v = path_spellings(Path::new("/private/tmp/does-not-exist-xcloom/wt"));
    assert!(v.contains(&"/private/tmp/does-not-exist-xcloom/wt".to_string()));
    assert!(v.contains(&"/tmp/does-not-exist-xcloom/wt".to_string()));
    assert!(v[0].len() >= v[v.len() - 1].len());
    let w = path_spellings(Path::new("/var/folders/x/wt/"));
    assert!(w.contains(&"/private/var/folders/x/wt".to_string()));
    assert!(w.contains(&"/var/folders/x/wt".to_string()));
    let u = path_spellings(Path::new("/Users/someone/app"));
    assert_eq!(u, vec!["/Users/someone/app".to_string()]);
}

#[test]
fn prefix_mappings_put_nested_derived_data_first_and_quote_spaces() {
    let m = prefix_mappings(
        Path::new("/Users/a/My App"),
        Path::new("/Users/a/My App/DerivedData"),
    );
    assert_eq!(m[0], "\"/Users/a/My App/DerivedData=/^dd\"");
    assert_eq!(m[1], "\"/Users/a/My App=/^wt\"");
    let n = prefix_mappings(Path::new("/w=x/app"), Path::new("/dd"));
    assert_eq!(n, vec!["/dd=/^dd".to_string()]);
}

#[test]
fn plan_maps_paths_and_shares_modules() {
    let td = tempfile::tempdir().unwrap();
    let wt = td.path().join("wt");
    let dd = td.path().join("dd");
    fs::create_dir_all(&wt).unwrap();
    let cas_env = vec![(
        "COMPILATION_CACHE_ENABLE_PLUGIN".to_string(),
        "YES".to_string(),
    )];
    let plan = plan_local_cache(
        &LocalCacheInputs {
            worktree: &wt,
            derived_data: &dd,
            cache_base: td.path(),
            fallback_cas: &td.path().join("cas"),
            cas_env: &cas_env,
            xcode_major: 27,
            requested: &["MODULE_CACHE_DIR=/custom".to_string()],
        },
        &policy(&[]),
    );
    let has = |p: &str| plan.settings.iter().any(|s| s.starts_with(p));
    assert!(plan.prefix_mapping);
    assert!(has("SWIFT_OTHER_PREFIX_MAPPINGS=") && has("CLANG_OTHER_PREFIX_MAPPINGS="));
    assert!(plan
        .settings
        .contains(&"SWIFT_ENABLE_PROJECT_PREFIX_MAPPING=NO".to_string()));
    assert!(plan
        .settings
        .contains(&"COMPILATION_CACHE_ENABLE_PLUGIN=YES".to_string()));
    assert!(plan.settings.contains(&format!(
        "COMPILATION_CACHE_CAS_PATH={}",
        plugin_cas_path(td.path()).display()
    )));
    assert!(has("SDK_EXPLICIT_MODULES_OUTPUT_PATH=") && has("SDK_STAT_CACHE_DIR="));
    assert!(
        !has("MODULE_CACHE_DIR="),
        "user-pinned settings must not be overridden"
    );
    assert!(
        !has("COMPILER_INDEX_STORE_ENABLE="),
        "index store stays at Xcode default"
    );
    assert!(plan
        .options
        .contains(&"-showBuildTimingSummary".to_string()));
    assert_eq!(plan.lldb_source_map[0].0, VIRTUAL_WORKTREE_ROOT);
    let lldb = write_lldb_source_map(&dd, &plan.lldb_source_map).unwrap();
    assert!(fs::read_to_string(lldb)
        .unwrap()
        .contains("target.source-map /^wt"));

    let cov = plan_local_cache(
        &LocalCacheInputs {
            worktree: &wt,
            derived_data: &dd,
            cache_base: td.path(),
            fallback_cas: &td.path().join("cas"),
            cas_env: &[],
            xcode_major: 27,
            requested: &["ENABLE_CODE_COVERAGE=YES".to_string()],
        },
        &policy(&[]),
    );
    assert!(!cov.prefix_mapping);
    assert!(!cov
        .settings
        .iter()
        .any(|s| s.starts_with("SWIFT_OTHER_PREFIX_MAPPINGS=")));
    assert!(cov
        .settings
        .iter()
        .any(|s| s.starts_with("COMPILATION_CACHE_CAS_PATH=")));
    assert!(cov
        .decisions
        .iter()
        .any(|d| d.contains("ENABLE_CODE_COVERAGE")));

    let old = plan_local_cache(
        &LocalCacheInputs {
            worktree: &wt,
            derived_data: &dd,
            cache_base: td.path(),
            fallback_cas: &td.path().join("cas"),
            cas_env: &[],
            xcode_major: 15,
            requested: &[],
        },
        &policy(&[]),
    );
    assert_eq!(old.settings, vec!["SDK_STAT_CACHE_ENABLE=YES".to_string()]);
}

#[test]
fn stable_env_drops_session_noise_and_keeps_toolchain_and_credentials_helpers() {
    let raw = vec![
        ("HOME".to_string(), "/Users/a".to_string()),
        ("TERM_SESSION_ID".to_string(), "w0t0p0:123".to_string()),
        ("AGENT_SESSION".to_string(), "abc".to_string()),
        ("SSH_AUTH_SOCK".to_string(), "/tmp/s".to_string()),
        ("GIT_SSH_COMMAND".to_string(), "ssh -i k".to_string()),
        ("SWIFTPM_NETRC".to_string(), "1".to_string()),
        ("MY_FLAG".to_string(), "1".to_string()),
    ];
    let (env, dropped) = stable_build_env(raw.clone(), &policy(&[(ENV_BUILD_ENV_PASS, "MY_FLAG")]));
    assert!(env.contains_key("HOME") && env.contains_key("SSH_AUTH_SOCK"));
    assert!(env.contains_key("GIT_SSH_COMMAND") && env.contains_key("SWIFTPM_NETRC"));
    assert!(env.contains_key("MY_FLAG"));
    assert_eq!(
        dropped,
        vec!["AGENT_SESSION".to_string(), "TERM_SESSION_ID".to_string()]
    );
    let (all, none) = stable_build_env(raw, &policy(&[(ENV_BUILD_ENV, "inherit")]));
    assert_eq!(all.len(), 7);
    assert!(none.is_empty());
    let mut a = Map::new();
    a.insert("A".to_string(), "1".to_string());
    a.insert("B".to_string(), "2".to_string());
    let mut b = Map::new();
    b.insert("B".to_string(), "2".to_string());
    b.insert("A".to_string(), "1".to_string());
    assert_eq!(env_fingerprint(&a), env_fingerprint(&b));
}

#[test]
fn package_resolved_lookup_handles_projects_and_workspaces() {
    let td = tempfile::tempdir().unwrap();
    let pr = td
        .path()
        .join("App.xcodeproj/project.xcworkspace/xcshareddata/swiftpm");
    fs::create_dir_all(&pr).unwrap();
    fs::write(pr.join("Package.resolved"), b"{}").unwrap();
    let got =
        package_resolved_path(td.path(), &["-project".into(), "App.xcodeproj".into()]).unwrap();
    assert!(got.ends_with("project.xcworkspace/xcshareddata/swiftpm/Package.resolved"));
    assert!(
        package_resolved_path(td.path(), &["-workspace".into(), "App.xcworkspace".into()])
            .is_none()
    );
    assert!(package_resolved_path(td.path(), &[]).is_none());
}

#[test]
fn source_packages_publish_then_seed_round_trip_is_idempotent() {
    let td = tempfile::tempdir().unwrap();
    let cache = td.path().join("cache");
    let resolved = td.path().join("Package.resolved");
    fs::write(
        &resolved,
        br#"{"pins":[{"identity":"dep","state":{"revision":"abc"}}]}"#,
    )
    .unwrap();
    let dd1 = td.path().join("dd1");
    let co = dd1.join("SourcePackages/checkouts/dep");
    fs::create_dir_all(&co).unwrap();
    fs::write(co.join("lib.swift"), b"public let x = 1").unwrap();

    // Unverified checkouts (no matching `.xcloom-resolved-hash`) must NEVER be published or stamped.
    assert!(
        publish_source_packages(&cache, &dd1, Some(&resolved), "27A1")
            .unwrap()
            .is_none()
    );
    assert!(
        !dd1.join("SourcePackages").join(SPM_HASH_MARKER).exists(),
        "publish_source_packages must never blindly write .xcloom-resolved-hash"
    );

    let key = mark_source_packages_verified(&dd1, Some(&resolved), "27A1")
        .unwrap()
        .unwrap();
    let msg = publish_source_packages(&cache, &dd1, Some(&resolved), "27A1")
        .unwrap()
        .unwrap();
    assert!(msg.contains("published"));
    assert!(is_complete_spm_snapshot(&spm_store_dir(&cache).join(&key)));
    assert!(
        publish_source_packages(&cache, &dd1, Some(&resolved), "27A1")
            .unwrap()
            .is_none()
    );

    let dd2 = td.path().join("dd2");
    let seeded = seed_source_packages(&cache, &dd2, Some(&resolved), "27A1")
        .unwrap()
        .unwrap();
    assert!(seeded.contains("seeded"), "{seeded}");
    assert_eq!(
        fs::read(dd2.join("SourcePackages/checkouts/dep/lib.swift")).unwrap(),
        b"public let x = 1"
    );
    let again = seed_source_packages(&cache, &dd2, Some(&resolved), "27A1")
        .unwrap()
        .unwrap();
    assert!(again.contains("already match"));
    // A different Xcode build never reuses the snapshot.
    let other = seed_source_packages(&cache, &td.path().join("dd3"), Some(&resolved), "28A1")
        .unwrap()
        .unwrap();
    assert!(other.contains("first build"));
    assert!(seed_source_packages(&cache, &dd2, None, "27A1")
        .unwrap()
        .unwrap()
        .contains("no Package.resolved"));
}

#[test]
fn partial_source_packages_snapshot_is_ignored_by_seed_and_repaired_by_publish() {
    let td = tempfile::tempdir().unwrap();
    let cache = td.path().join("cache");
    let resolved = td.path().join("Package.resolved");
    fs::write(
        &resolved,
        br#"{"pins":[{"identity":"dep","state":{"revision":"rev2"}}]}"#,
    )
    .unwrap();
    let key = spm_snapshot_key(&fs::read(&resolved).unwrap(), "27A1");

    // Simulate an interrupted/partial snapshot directory lacking `.xcloom-snapshot-complete`.
    let partial_dest = spm_store_dir(&cache).join(&key);
    fs::create_dir_all(partial_dest.join("checkouts/dep")).unwrap();
    fs::write(
        partial_dest.join("checkouts/dep/lib.swift"),
        b"CORRUPT_PARTIAL",
    )
    .unwrap();
    assert!(!is_complete_spm_snapshot(&partial_dest));

    // Seeding MUST ignore the incomplete snapshot.
    let dd_seed = td.path().join("dd_seed");
    let seed_note = seed_source_packages(&cache, &dd_seed, Some(&resolved), "27A1")
        .unwrap()
        .unwrap();
    assert!(seed_note.contains("first build"), "{seed_note}");
    assert!(!dd_seed.join("SourcePackages").exists());

    // Publishing verified checkouts MUST atomically repair/replace the partial snapshot.
    let dd_good = td.path().join("dd_good");
    fs::create_dir_all(dd_good.join("SourcePackages/checkouts/dep")).unwrap();
    fs::write(
        dd_good.join("SourcePackages/checkouts/dep/lib.swift"),
        b"GOOD_REV2",
    )
    .unwrap();
    mark_source_packages_verified(&dd_good, Some(&resolved), "27A1").unwrap();
    let pub_note = publish_source_packages(&cache, &dd_good, Some(&resolved), "27A1")
        .unwrap()
        .unwrap();
    assert!(pub_note.contains("published"), "{pub_note}");
    assert!(is_complete_spm_snapshot(&partial_dest));
    assert_eq!(
        fs::read(partial_dest.join("checkouts/dep/lib.swift")).unwrap(),
        b"GOOD_REV2"
    );
}

#[test]
fn concurrent_publish_source_packages_serializes_repair_and_never_deletes_committed_snapshot() {
    let td = tempfile::tempdir().unwrap();
    let cache = td.path().join("cache");
    let resolved = td.path().join("Package.resolved");
    fs::write(
        &resolved,
        br#"{"pins":[{"identity":"dep","state":{"revision":"race-rev"}}]}"#,
    )
    .unwrap();
    let key = spm_snapshot_key(&fs::read(&resolved).unwrap(), "27A1");

    // Pre-seed a broken partial snapshot at `dest` so every concurrent publisher attempts repair.
    let store = spm_store_dir(&cache);
    let dest = store.join(&key);
    fs::create_dir_all(dest.join("checkouts/dep")).unwrap();
    fs::write(dest.join("checkouts/dep/lib.swift"), b"BROKEN_PARTIAL").unwrap();

    const WORKERS: usize = 8;
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(WORKERS));
    let mut handles = Vec::with_capacity(WORKERS);
    for idx in 0..WORKERS {
        let dd = td.path().join(format!("dd_{idx}"));
        fs::create_dir_all(dd.join("SourcePackages/checkouts/dep")).unwrap();
        fs::write(
            dd.join("SourcePackages/checkouts/dep/lib.swift"),
            b"GOOD_CONCURRENT",
        )
        .unwrap();
        mark_source_packages_verified(&dd, Some(&resolved), "27A1").unwrap();

        let cache_c = cache.clone();
        let resolved_c = resolved.clone();
        let bar = std::sync::Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            bar.wait();
            publish_source_packages(&cache_c, &dd, Some(&resolved_c), "27A1")
        }));
    }

    let mut published_count = 0usize;
    for h in handles {
        let res = h.join().expect("publisher thread must not panic").unwrap();
        if res.is_some() {
            published_count += 1;
        }
    }
    assert_eq!(
        published_count, 1,
        "exactly one concurrent publisher should commit the snapshot"
    );
    assert!(
        is_complete_spm_snapshot(&dest),
        "committed snapshot must remain complete after all concurrent publishers finish"
    );
    assert_eq!(
        fs::read(dest.join("checkouts/dep/lib.swift")).unwrap(),
        b"GOOD_CONCURRENT"
    );
    assert!(store.join(".publish.lock").is_file());
    let leftover_tmps: Vec<String> = fs::read_dir(&store)
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n.starts_with(".tmp-") || n.starts_with(".partial-"))
        .collect();
    assert!(
        leftover_tmps.is_empty(),
        "no staging or partial dirs should remain: {leftover_tmps:?}"
    );
}

#[test]
fn orphan_derived_data_is_collected_only_when_owner_is_gone_and_idle() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("derived-data");
    let live_wt = td.path().join("live");
    fs::create_dir_all(&live_wt).unwrap();
    let live = root.join("live-1");
    let gone = root.join("gone-1");
    let foreign = root.join("foreign");
    mark_derived_data_owner(&live, &live_wt);
    mark_derived_data_owner(&gone, &td.path().join("deleted-worktree"));
    fs::create_dir_all(&foreign).unwrap();
    fs::write(gone.join("blob"), vec![0u8; 100]).unwrap();
    let now = SystemTime::now();
    assert_eq!(
        collect_orphan_derived_data(&root, Duration::from_secs(3600), now).0,
        0
    );
    let later = now + Duration::from_secs(7200);
    let (n, bytes) = collect_orphan_derived_data(&root, Duration::from_secs(3600), later);
    assert_eq!(n, 1);
    assert!(bytes >= 100);
    assert!(!gone.exists() && live.exists() && foreign.exists());
}

#[test]
fn cas_socket_is_stable_per_worktree_and_exclusive() {
    let td = tempfile::tempdir().unwrap();
    let fb = td.path().join("fallback");
    let dd1 = td.path().join("dd1");
    let (a, d) = {
        let _gate = CHILD_PROCESS_GATE
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let (a, lock_a) = stable_cas_socket(&dd1, &fb);
        assert!(
            lock_a.is_some(),
            "first build of a worktree gets the stable path"
        );
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let fd = lock_a.as_ref().unwrap()._file.file().as_raw_fd();
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            assert!(
                flags >= 0 && (flags & libc::FD_CLOEXEC) != 0,
                "ActivityLock lockfile FD must set FD_CLOEXEC (got flags={flags})"
            );
        }
        assert!(a.starts_with("/tmp/") && a.ends_with("c.sock") && a.as_os_str().len() < 104);
        // A concurrent second build of the same worktree must not share (and unlink) the socket.
        let (b, lock_b) = stable_cas_socket(&dd1, &fb);
        assert_eq!(b, fb.join("c.sock"));
        assert!(lock_b.is_none());
        drop(lock_a);
        let (c, _lock_c) = stable_cas_socket(&dd1, &fb);
        assert_eq!(c, a, "same worktree, same path across builds");
        let (d, lock_d) = stable_cas_socket(&td.path().join("dd2"), &fb);
        assert_ne!(d, a, "other worktrees get their own socket");
        drop((_lock_c, lock_d));
        (a, d)
    };
    for p in [&a, &d] {
        let _ = fs::remove_dir_all(p.parent().unwrap());
    }
}

#[test]
fn auto_gc_enforces_budget_once_per_interval_and_yields_to_running_builds() {
    let td = tempfile::tempdir().unwrap();
    let cache = td.path();
    let l1 = cache.join("cas-l1");
    for i in 0..4u8 {
        let d = l1.join("raw").join(format!("0{i}"));
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join(format!("0{i}aa")), vec![i; 1000]).unwrap();
    }
    let plugin = plugin_cas_path(cache).join("plugin");
    fs::create_dir_all(&plugin).unwrap();
    fs::write(plugin.join("leaf.v1"), vec![0u8; 4000]).unwrap();
    let mut p = policy(&[]);
    p.cas_max_bytes = 2500;
    let now = SystemTime::now();
    {
        let _gate = CHILD_PROCESS_GATE
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let _busy = ActivityLock::shared(&activity_lock_path(cache)).unwrap();
        let v = maybe_auto_gc(cache, &l1, None, &p, now);
        assert_eq!(v["skipped"], "another local build is running");
    }
    let v = maybe_auto_gc(cache, &l1, None, &p, now);
    assert!(v["cas_bytes_after"].as_u64().unwrap() <= 2500, "{v}");
    assert_eq!(v["plugin_store_bytes"], 4000);
    assert_eq!(v["plugin_store_dropped"], true);
    assert!(!plugin_cas_path(cache).exists());
    assert!(maybe_auto_gc(cache, &l1, None, &p, now + Duration::from_secs(60)).is_null());
    assert!(!maybe_auto_gc(cache, &l1, None, &p, now + AUTO_GC_INTERVAL * 2).is_null());
    p.cas_max_bytes = 0;
    assert!(maybe_auto_gc(cache, &l1, None, &p, now)
        .get("skipped")
        .is_some());
}

fn write_test_priors_fixture(
    root: &Path,
    module: &str,
    major: u16,
    minor: u16,
    src_name: &str,
    priors_mtime: SystemTime,
) -> (PathBuf, Vec<u8>) {
    let src_dir = root.join("wt/Sources");
    fs::create_dir_all(&src_dir).unwrap();
    let src = fs::canonicalize(&src_dir).unwrap().join(src_name);
    fs::write(&src, format!("// {src_name}\n")).unwrap();
    let src_mtime = fs::metadata(&src)
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap();
    let input = crate::swift_priors::PriorsInput {
        path: src.to_string_lossy().into_owned(),
        mod_time_secs: src_mtime.as_secs(),
        mod_time_nanos: src_mtime.subsec_nanos(),
        status: 1,
    };
    let bytes = crate::swift_priors::build_test_priors(major, minor, vec![input]);
    let dir = root.join("dd/Build/Intermediates.noindex").join(format!(
        "App.build/Debug-iphonesimulator/{module}.build/Objects-normal/arm64"
    ));
    fs::create_dir_all(&dir).unwrap();
    let priors = dir.join(format!("{module}-primary.priors"));
    fs::write(&priors, &bytes).unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&priors)
        .unwrap()
        .set_modified(priors_mtime)
        .unwrap();
    (priors, bytes)
}

#[test]
fn priors_fix_is_on_by_default_and_can_be_disabled_via_env() {
    let build_start = SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_000_050);
    let recent = SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_000_100);

    // 1. Default (env unset): fix_priors is ON and patches verified 1.6 `.priors` files.
    {
        let td = tempfile::tempdir().unwrap();
        let work_dir = td.path().join("work");
        fs::create_dir_all(&work_dir).unwrap();
        let (priors, original) =
            write_test_priors_fixture(td.path(), "CoreModel", 1, 6, "Model.swift", recent);
        let mtime_before = fs::metadata(&priors).unwrap().modified().unwrap();

        let mut session = LocalCacheSession::new(
            &td.path().join("wt"),
            &td.path().join("dd"),
            &td.path().join("cache"),
            &td.path().join("cache/cas-l1"),
        );
        session.policy = policy(&[]);
        assert!(session.policy.fix_priors, "fix_priors must default ON");
        session.begin_build_at(build_start);
        let mut stderr_buf = Vec::new();
        session.after_build_with_stderr(&work_dir, "", &HashMap::new(), true, &mut stderr_buf);

        let patched = fs::read(&priors).unwrap();
        assert_ne!(patched, original);
        assert_eq!(patched.len(), original.len());
        assert_eq!(
            crate::swift_priors::read_priors(&patched).unwrap().inputs[0].status,
            0
        );
        assert_eq!(
            fs::metadata(&priors).unwrap().modified().unwrap(),
            mtime_before
        );
        assert!(
            stderr_buf.is_empty(),
            "verified 1.6 build should not emit stderr skip notices: {}",
            String::from_utf8_lossy(&stderr_buf)
        );
        for pf in [
            &session.setup_json()["priors_fix"],
            &session.report_json()["priors_fix"],
        ] {
            assert_eq!(pf["enabled"], true);
            assert_eq!(pf["active"], true);
            assert_eq!(pf["files_patched"], 1);
            assert_eq!(pf["inputs_marked"], 1);
            assert_eq!(pf["notices"], json!([]));
        }
    }

    // 2. Explicit opt-out (`off`, `0`, `false`, `no`): leaves verified 1.6 files untouched.
    for opt_out in ["off", "0", "false", "no"] {
        let td = tempfile::tempdir().unwrap();
        let work_dir = td.path().join("work");
        fs::create_dir_all(&work_dir).unwrap();
        let (priors, original) =
            write_test_priors_fixture(td.path(), "CoreModel", 1, 6, "Model.swift", recent);

        let mut session = LocalCacheSession::new(
            &td.path().join("wt"),
            &td.path().join("dd"),
            &td.path().join("cache"),
            &td.path().join("cache/cas-l1"),
        );
        session.policy = policy(&[(ENV_FIX_PRIORS, opt_out)]);
        assert!(
            !session.policy.fix_priors,
            "{opt_out} must disable fix_priors"
        );
        session.begin_build_at(build_start);
        let mut stderr_buf = Vec::new();
        session.after_build_with_stderr(&work_dir, "", &HashMap::new(), true, &mut stderr_buf);

        assert_eq!(
            fs::read(&priors).unwrap(),
            original,
            "opt-out {opt_out} touched file"
        );
        assert_eq!(
            session.setup_json()["priors_fix"],
            json!({ "enabled": false })
        );
        assert_eq!(
            session.report_json()["priors_fix"],
            json!({ "enabled": false })
        );
        assert!(stderr_buf.is_empty());
    }
}

#[test]
fn priors_fix_never_runs_for_untrusted_pr() {
    let td = tempfile::tempdir().unwrap();
    let work_dir = td.path().join("work");
    fs::create_dir_all(&work_dir).unwrap();
    let build_start = SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_000_050);
    let recent = SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_000_100);
    let (priors, original) =
        write_test_priors_fixture(td.path(), "CoreModel", 1, 6, "Model.swift", recent);

    let mut session = LocalCacheSession::new(
        &td.path().join("wt"),
        &td.path().join("dd"),
        &td.path().join("cache"),
        &td.path().join("cache/cas-l1"),
    );
    // Even with the default policy (fix_priors = true), untrusted PR builds skip priors_fix.
    session.policy = policy(&[]);
    assert!(session.policy.fix_priors);
    session.set_untrusted_pr(true);
    session.begin_build_at(build_start);
    session.after_build(&work_dir, "", &HashMap::new(), true);

    assert_eq!(fs::read(&priors).unwrap(), original);
    let setup_pf = &session.setup_json()["priors_fix"];
    assert_eq!(setup_pf["enabled"], true);
    assert_eq!(setup_pf["active"], false);
    assert_eq!(setup_pf["skipped_reason"], "untrusted_pr");
    assert_eq!(setup_pf["files_patched"], 0);
    assert_eq!(session.report_json()["priors_fix"], *setup_pf);
    assert!(
        !td.path().join("cache/cache-explain").exists(),
        "untrusted_pr session.after_build must not create <cache_base>/cache-explain/"
    );
    assert!(
        !td.path().join("cache/.xcloom-auto-gc.stamp").exists(),
        "untrusted_pr session.after_build must skip maybe_auto_gc on shared cache_base"
    );
    assert_eq!(session.setup_json()["auto_gc"]["skipped"], "untrusted_pr");

    // Seed a trusted ledger and verify a subsequent untrusted_pr after_build neither reads nor
    // snapshots nor mutates `<cache_base>/cache-explain/` and skips shared auto-GC.
    let cache = td.path().join("cache");
    let wt = td.path().join("wt");
    let dd = td.path().join("dd");
    let family = crate::cache_explain::repo_family_id(&wt);
    let shared_ledger = crate::cache_explain::ledger_path(&cache, &family);
    let log_trusted = format!(
        "CompileC {dd}/o {wt}/A.m normal arm64 (in target 'App' from project 'App')\n\
         note: Cache miss for key: 0~TRUSTED1\n",
        dd = dd.display(),
        wt = wt.display(),
    );
    let mut trusted = LocalCacheSession::new(&wt, &dd, &cache, &cache.join("cas-l1"));
    trusted.policy = policy(&[("XCLOOM_FIX_PRIORS", "0"), ("XCLOOM_CAS_MAX_GB", "0")]);
    trusted.after_build(&work_dir, &log_trusted, &HashMap::new(), true);
    let before_bytes = fs::read(&shared_ledger).unwrap();
    let before_files: std::collections::BTreeSet<String> =
        fs::read_dir(cache.join("cache-explain"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();

    let untrusted_work = td.path().join("work-untrusted");
    fs::create_dir_all(&untrusted_work).unwrap();
    let log_untrusted = format!(
        "CompileC {dd}/o {wt}/A.m normal arm64 (in target 'App' from project 'App')\n\
         note: Cache miss for key: 0~UNTRUSTED2\n",
        dd = dd.display(),
        wt = wt.display(),
    );
    let mut untrusted = LocalCacheSession::new(&wt, &dd, &cache, &cache.join("cas-l1"));
    untrusted.policy = policy(&[("XCLOOM_FIX_PRIORS", "0")]);
    untrusted.set_untrusted_pr(true);
    untrusted.after_build(&untrusted_work, &log_untrusted, &HashMap::new(), true);
    assert_eq!(untrusted.report_json()["misses"], 1);
    assert_eq!(
        untrusted.report_json()["keys_compared"],
        0,
        "untrusted_pr must not compare against the shared trusted ledger: {}",
        untrusted.report_json()
    );
    assert!(
        untrusted.report_json()["reasons"][0]["examples"][0]
            .as_str()
            .is_some_and(|s| s.contains("no prior ledger record")),
        "untrusted_pr must see an empty ledger, not the trusted ledger: {}",
        untrusted.report_json()
    );
    assert!(
        !untrusted.report_json().to_string().contains("TRUSTED1"),
        "untrusted_pr report must not leak keys from the shared trusted ledger"
    );
    assert!(
        !untrusted_work
            .join(crate::cache_explain::CACHE_WHY_PRIOR_LEDGER_FILENAME)
            .exists(),
        "untrusted_pr must not snapshot the shared trusted ledger into work_dir"
    );
    assert!(
        !cache.join(".xcloom-auto-gc.stamp").exists(),
        "untrusted_pr must skip maybe_auto_gc even when cas_max_bytes > 0"
    );
    assert!(
        !cache.join("untrusted/cache-explain").exists(),
        "untrusted_pr must not write untrusted/cache-explain either"
    );
    assert_eq!(
        fs::read(&shared_ledger).unwrap(),
        before_bytes,
        "untrusted_pr session.after_build must never mutate existing shared xcodebuild ledger"
    );
    let after_files: std::collections::BTreeSet<String> = fs::read_dir(cache.join("cache-explain"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(after_files, before_files);
}

#[test]
fn priors_fix_never_runs_on_failed_build() {
    let td = tempfile::tempdir().unwrap();
    let work_dir = td.path().join("work");
    fs::create_dir_all(&work_dir).unwrap();
    let build_start = SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_000_050);
    let recent = SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_000_100);
    let (priors, original) =
        write_test_priors_fixture(td.path(), "CoreModel", 1, 6, "Model.swift", recent);

    let mut session = LocalCacheSession::new(
        &td.path().join("wt"),
        &td.path().join("dd"),
        &td.path().join("cache"),
        &td.path().join("cache/cas-l1"),
    );
    session.policy = policy(&[]);
    assert!(session.policy.fix_priors);
    session.begin_build_at(build_start);
    session.after_build(
        &work_dir,
        "error: compilation failed",
        &HashMap::new(),
        false,
    );

    assert_eq!(fs::read(&priors).unwrap(), original);
    let setup_pf = &session.setup_json()["priors_fix"];
    assert_eq!(setup_pf["enabled"], true);
    assert_eq!(setup_pf["active"], false);
    assert_eq!(setup_pf["skipped_reason"], "build_failed");
    assert_eq!(setup_pf["files_patched"], 0);
    assert!(session.report_json().is_null());
}

#[test]
fn priors_fix_post_success_marks_recent_and_guards_version_and_mtime() {
    let td = tempfile::tempdir().unwrap();
    let work_dir = td.path().join("work");
    fs::create_dir_all(&work_dir).unwrap();
    let old = SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_000_000);
    let build_start = SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_000_050);
    let recent = SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_000_100);

    let (old_priors, old_bytes) =
        write_test_priors_fixture(td.path(), "OlderMod", 1, 6, "Old.swift", old);
    let (cur_priors, cur_bytes) =
        write_test_priors_fixture(td.path(), "CurrentMod", 1, 6, "Current.swift", recent);
    let (future_ver_priors, future_ver_bytes) =
        write_test_priors_fixture(td.path(), "FutureMod", 1, 7, "Future.swift", recent);
    let cur_mtime_before = fs::metadata(&cur_priors).unwrap().modified().unwrap();

    // Without begin_build, build_started_at is unknown so nothing is touched.
    let mut unstarted = LocalCacheSession::new(
        &td.path().join("wt"),
        &td.path().join("dd"),
        &td.path().join("cache"),
        &td.path().join("cache/cas-l1"),
    );
    unstarted.policy = policy(&[]);
    unstarted.after_build(&work_dir, "", &HashMap::new(), true);
    assert_eq!(
        unstarted.setup_json()["priors_fix"]["skipped_reason"],
        "build_start_unknown"
    );
    assert_eq!(fs::read(&cur_priors).unwrap(), cur_bytes);

    // Normal trusted successful build (default policy): marks only CurrentMod (1.6, mtime >= build_start),
    // ignores OlderMod (mtime < build_start), skips FutureMod (unverified 1.7).
    let mut session = LocalCacheSession::new(
        &td.path().join("wt"),
        &td.path().join("dd"),
        &td.path().join("cache"),
        &td.path().join("cache/cas-l1"),
    );
    session.policy = policy(&[]);
    session.begin_build_at(build_start);
    let mut stderr_buf = Vec::new();
    session.after_build_with_stderr(&work_dir, "", &HashMap::new(), true, &mut stderr_buf);

    // Older and unverified-version files are untouched byte-for-byte.
    assert_eq!(fs::read(&old_priors).unwrap(), old_bytes);
    assert_eq!(fs::read(&future_ver_priors).unwrap(), future_ver_bytes);

    // CurrentMod status 1 -> 0, mtime preserved.
    let patched = fs::read(&cur_priors).unwrap();
    assert_ne!(patched, cur_bytes);
    assert_eq!(patched.len(), cur_bytes.len());
    let info = crate::swift_priors::read_priors(&patched).unwrap();
    assert_eq!(info.inputs.len(), 1);
    assert_eq!(info.inputs[0].status, 0);
    assert_eq!(
        fs::metadata(&cur_priors).unwrap().modified().unwrap(),
        cur_mtime_before
    );

    // Diagnostic notice emitted to stderr.
    let stderr_text = String::from_utf8(stderr_buf).unwrap();
    assert!(
        stderr_text.contains("priors fix skipped: format version 1.7 unverified"),
        "stderr missing unverified version notice:\n{stderr_text}"
    );

    // Telemetry in both cache_setup and cache_report is honest and structured.
    for pf in [
        &session.setup_json()["priors_fix"],
        &session.report_json()["priors_fix"],
    ] {
        assert_eq!(pf["enabled"], true);
        assert_eq!(pf["active"], true);
        assert_eq!(pf["supported_versions"], json!(["1.6"]));
        assert_eq!(pf["files_scanned"], 2);
        assert_eq!(pf["files_patched"], 1);
        assert_eq!(pf["inputs_marked"], 1);
        assert_eq!(pf["skipped_unsupported_version"], 1);
        assert_eq!(pf["skipped_other"], 0);
        assert_eq!(pf["skipped"].as_array().unwrap().len(), 1);
        assert_eq!(
            pf["skipped"][0]["reason"],
            "priors fix skipped: format version 1.7 unverified"
        );
        assert!(
            pf["notices"][0]
                .as_str()
                .unwrap()
                .contains("priors fix skipped: format version 1.7 unverified"),
            "{pf}"
        );
    }
}

#[test]
fn priors_fix_unverified_version_emits_stderr_json_and_cache_why_notice() {
    let td = tempfile::tempdir().unwrap();
    let wt = td.path().join("wt");
    let dd = td.path().join("dd");
    let cache = td.path().join("cache");
    let build_start = SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_000_050);
    let recent = SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_000_100);

    let (v17_path, v17_bytes) =
        write_test_priors_fixture(td.path(), "FutureOneSeven", 1, 7, "OneSeven.swift", recent);
    let (v20_path, v20_bytes) =
        write_test_priors_fixture(td.path(), "FutureTwoZero", 2, 0, "TwoZero.swift", recent);
    let v17_mtime = fs::metadata(&v17_path).unwrap().modified().unwrap();
    let v20_mtime = fs::metadata(&v20_path).unwrap().modified().unwrap();

    let rec_path = crate::cache_explain::cache_why_record_path(&cache, &wt).unwrap();
    let work_dir = rec_path.parent().unwrap();
    fs::create_dir_all(work_dir).unwrap();

    let cache_log = format!(
        "SwiftCompile normal arm64 Compiling\\ OneSeven.swift {}/Sources/OneSeven.swift (in target 'FutureOneSeven' from project 'App')\nCache hit\n\n** BUILD SUCCEEDED **\n",
        wt.display()
    );

    let mut session = LocalCacheSession::new(&wt, &dd, &cache, &cache.join("cas-l1"));
    session.policy = policy(&[]);
    session.begin_build_at(build_start);
    let mut stderr_buf = Vec::new();
    session.after_build_with_stderr(work_dir, &cache_log, &HashMap::new(), true, &mut stderr_buf);

    // Unverified files stay 100% untouched (bytes and mtime).
    assert_eq!(fs::read(&v17_path).unwrap(), v17_bytes);
    assert_eq!(fs::read(&v20_path).unwrap(), v20_bytes);
    assert_eq!(
        fs::metadata(&v17_path).unwrap().modified().unwrap(),
        v17_mtime
    );
    assert_eq!(
        fs::metadata(&v20_path).unwrap().modified().unwrap(),
        v20_mtime
    );

    // Stderr contains both exact version notices.
    let stderr_text = String::from_utf8(stderr_buf).unwrap();
    assert!(
        stderr_text.contains("priors fix skipped: format version 1.7 unverified"),
        "stderr missing 1.7 notice:\n{stderr_text}"
    );
    assert!(
        stderr_text.contains("priors fix skipped: format version 2.0 unverified"),
        "stderr missing 2.0 notice:\n{stderr_text}"
    );

    // Structured JSON reports 2 unverified skips and 0 patched.
    let pf = &session.report_json()["priors_fix"];
    assert_eq!(pf["files_patched"], 0);
    assert_eq!(pf["skipped_unsupported_version"], 2);
    assert_eq!(pf["skipped_other"], 0);
    let reasons: Vec<&str> = pf["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["reason"].as_str().unwrap())
        .collect();
    assert!(
        reasons.contains(&"priors fix skipped: format version 1.7 unverified"),
        "{pf}"
    );
    assert!(
        reasons.contains(&"priors fix skipped: format version 2.0 unverified"),
        "{pf}"
    );

    // `cache-why` (both full and target-scoped) surfaces the exact notices in JSON and human output.
    for why in [
        crate::cache_explain::run_cache_why(&wt, None, None, Some(&cache)).unwrap(),
        crate::cache_explain::run_cache_why(&wt, Some("FutureOneSeven"), None, Some(&cache))
            .unwrap(),
    ] {
        let human = crate::cache_explain::format_human(&why["cache_report"]);
        assert!(
            human.contains("priors fix skipped: format version 1.7 unverified"),
            "cache-why human output missing 1.7 notice:\n{human}"
        );
        assert!(
            human.contains("priors fix skipped: format version 2.0 unverified"),
            "cache-why human output missing 2.0 notice:\n{human}"
        );
        assert_eq!(
            why["cache_report"]["priors_fix"]["skipped_unsupported_version"],
            2
        );
    }
}

#[test]
fn priors_fix_corrupt_file_leaves_files_untouched_and_reports_parse_skip() {
    let td = tempfile::tempdir().unwrap();
    let wt = td.path().join("wt");
    let dd = td.path().join("dd");
    let cache = td.path().join("cache");
    let build_start = SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_000_050);
    let recent = SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_000_100);

    let (valid_path, valid_bytes) =
        write_test_priors_fixture(td.path(), "TruncMod", 1, 6, "Trunc.swift", recent);
    let truncated_bytes = valid_bytes[..valid_bytes.len() / 2].to_vec();
    fs::write(&valid_path, &truncated_bytes).unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&valid_path)
        .unwrap()
        .set_modified(recent)
        .unwrap();

    let bad_dir = dd.join("Build/Intermediates.noindex/App.build/Debug-iphonesimulator/CorruptMod.build/Objects-normal/arm64");
    fs::create_dir_all(&bad_dir).unwrap();
    let corrupt_path = bad_dir.join("CorruptMod-primary.priors");
    let corrupt_bytes = b"NOT_DDEP_GARBAGE_BYTES".to_vec();
    fs::write(&corrupt_path, &corrupt_bytes).unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&corrupt_path)
        .unwrap()
        .set_modified(recent)
        .unwrap();

    let rec_path = crate::cache_explain::cache_why_record_path(&cache, &wt).unwrap();
    let work_dir = rec_path.parent().unwrap();
    fs::create_dir_all(work_dir).unwrap();
    let cache_log = format!(
        "SwiftCompile normal arm64 Compiling\\ Trunc.swift {}/Sources/Trunc.swift (in target 'TruncMod' from project 'App')\nCache hit\n\n** BUILD SUCCEEDED **\n",
        wt.display()
    );

    let mut session = LocalCacheSession::new(&wt, &dd, &cache, &cache.join("cas-l1"));
    session.policy = policy(&[]);
    session.begin_build_at(build_start);
    let mut stderr_buf = Vec::new();
    let saved_log = session.after_build_with_stderr(
        work_dir,
        &cache_log,
        &HashMap::new(),
        true,
        &mut stderr_buf,
    );
    assert!(saved_log.is_some());

    // Corrupt files stay byte-for-byte untouched and build report succeeds cleanly.
    assert_eq!(fs::read(&valid_path).unwrap(), truncated_bytes);
    assert_eq!(fs::read(&corrupt_path).unwrap(), corrupt_bytes);

    let pf = &session.report_json()["priors_fix"];
    assert_eq!(pf["enabled"], true);
    assert_eq!(pf["active"], true);
    assert_eq!(pf["files_scanned"], 2);
    assert_eq!(pf["files_patched"], 0);
    assert_eq!(pf["skipped_unsupported_version"], 0);
    assert_eq!(pf["skipped_other"], 2);
    for entry in pf["skipped"].as_array().unwrap() {
        assert!(
            entry["reason"]
                .as_str()
                .unwrap()
                .starts_with("priors fix skipped: failed to parse priors file ("),
            "unexpected parse-skip reason: {entry}"
        );
    }

    let stderr_text = String::from_utf8(stderr_buf).unwrap();
    assert!(
        stderr_text.contains("priors fix skipped: failed to parse priors file ("),
        "stderr missing parse failure notice:\n{stderr_text}"
    );

    let why = crate::cache_explain::run_cache_why(&wt, None, None, Some(&cache)).unwrap();
    let human = crate::cache_explain::format_human(&why["cache_report"]);
    assert!(
        human.contains("priors fix skipped: failed to parse priors file ("),
        "cache-why human output missing parse failure notice:\n{human}"
    );
}

#[test]
fn set_xcode_build_idempotent_lldbinit_and_after_build_timings_ms() {
    let td = tempfile::tempdir().unwrap();
    let wt = td.path().join("wt");
    let dd = td.path().join("dd");
    let cache = td.path().join("cache");
    let work = td.path().join("work");
    fs::create_dir_all(&wt).unwrap();
    fs::create_dir_all(&dd).unwrap();
    fs::create_dir_all(&work).unwrap();

    // Idempotent lldbinit: second write with identical map must not rewrite the file.
    let map = vec![("/^wt".to_string(), wt.to_string_lossy().into_owned())];
    let p1 = write_lldb_source_map(&dd, &map).unwrap();
    let past = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    fs::OpenOptions::new()
        .write(true)
        .open(&p1)
        .unwrap()
        .set_modified(past)
        .unwrap();
    let p2 = write_lldb_source_map(&dd, &map).unwrap();
    assert_eq!(p1, p2);
    assert_eq!(
        fs::metadata(&p2).unwrap().modified().unwrap(),
        past,
        "unchanged lldbinit must not be rewritten"
    );

    // Pre-supplied xcode_build is preserved across prepare() without re-probing developer_dir.
    let mut session = LocalCacheSession::new(&wt, &dd, &cache, &cache.join("cas-l1"));
    session.set_xcode_build("27A9275".to_string());
    let env = HashMap::new();
    let _ = session.prepare(&[], &[], 27, &env, None, &[]);
    assert_eq!(session.xcode_build(), "27A9275");

    // after_build_timings_ms records every sub-phase as a non-negative number.
    session.begin_build();
    let mut stderr_buf = Vec::new();
    let _ = session.after_build_with_stderr(
        &work,
        "** BUILD SUCCEEDED **\n",
        &env,
        true,
        &mut stderr_buf,
    );
    let timings = session.after_build_timings_ms();
    for key in [
        "log_write_ms",
        "priors_fix_ms",
        "spm_publish_ms",
        "repo_family_ms",
        "prior_ledger_snapshot_ms",
        "explain_eval_ms",
        "cache_explain_ms",
        "auto_gc_ms",
        "cache_why_write_ms",
    ] {
        assert!(
            timings[key].as_f64().is_some_and(|v| v >= 0.0),
            "missing or invalid timing key `{key}` in {timings}"
        );
    }
}

#[test]
fn gc_direct_cas_prunes_oldest_entries_across_all_three_roots_to_budget() {
    let td = tempfile::tempdir().unwrap();
    let cache_base = td.path().join("cache-base");
    let direct = cache_base.join("direct-cas");
    let untrusted = cache_base.join("untrusted/direct-cas");
    let global = cache_base.join("global-direct-cas");

    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let t_oldest = now - Duration::from_secs(5 * 86_400);
    let t_mid = now - Duration::from_secs(3 * 86_400);
    let t_newest = now - Duration::from_secs(60);
    let t_stale_tmp = now - Duration::from_secs(7200);

    let write_entry = |path: &Path, bytes: usize, mtime: SystemTime| {
        if let Some(p) = path.parent() {
            fs::create_dir_all(p).unwrap();
        }
        fs::write(path, vec![0x5Au8; bytes]).unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(mtime)
            .unwrap();
    };

    // 3 entries of 1000 bytes each across direct-cas, untrusted/direct-cas, and global-direct-cas
    let old_direct = direct.join("clang/old.o");
    let mid_untrusted = untrusted.join("link/mid_entry/bin");
    let new_global = global.join("spm-mod/new_entry/libA.a");
    let stale_tmp = direct.join("clang/.stage-file-1-1");
    write_entry(&old_direct, 1000, t_oldest);
    write_entry(&mid_untrusted, 1000, t_mid);
    write_entry(&new_global, 1000, t_newest);
    write_entry(&stale_tmp, 500, t_stale_tmp);

    let roots = client_direct_cas_roots(&cache_base, None);
    // Budget = 1500 bytes -> must evict oldest (old_direct) + mid (mid_untrusted) and keep newest (new_global)
    let stats = gc_direct_cas_at(&roots, 1500, 30, now).unwrap();
    assert_eq!(stats.roots_scanned, 3);
    assert_eq!(stats.temp_entries_cleaned, 1);
    assert_eq!(stats.removed_entries, 2);
    assert!(stats.total_bytes_after <= 1500);
    assert!(!old_direct.exists());
    assert!(!untrusted.join("link/mid_entry").exists());
    assert!(new_global.is_file());
    assert!(!stale_tmp.exists());
    // Victims went through `.trash`, which is emptied once the lock is released.
    for root in &roots {
        let trash = root.join(xcloom_core::cas_entry::gate::TRASH_DIR_NAME);
        assert!(
            fs::read_dir(&trash).map_or(true, |mut rd| rd.next().is_none()),
            "{} not emptied",
            trash.display()
        );
    }
}

#[test]
fn gc_direct_cas_skips_roots_a_build_is_reading_and_pairs_seals_with_entries() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("direct-cas");
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let old = now - Duration::from_secs(40 * 86_400);
    let entry = root.join("link/k1");
    fs::create_dir_all(&entry).unwrap();
    fs::write(entry.join("bin"), vec![1u8; 100]).unwrap();
    let seal = xcloom_core::cas_entry::seal_path(&entry);
    fs::write(&seal, b"{}").unwrap();
    let orphan_seal = xcloom_core::cas_entry::seal_path(&root.join("link/gone"));
    fs::write(&orphan_seal, b"{}").unwrap();
    for p in [&entry.join("bin"), &entry, &seal] {
        fs::File::open(p).unwrap().set_modified(old).unwrap();
    }
    let roots = vec![root.clone()];

    // A build holds the root: nothing is collected, not even 40-day-old entries.
    let reader = xcloom_core::cas_entry::gate::shared(&root).unwrap();
    let busy = gc_direct_cas_at(&roots, 0, 30, now).unwrap();
    assert_eq!(
        (busy.roots_busy, busy.roots_scanned, busy.removed_entries),
        (1, 0, 0)
    );
    assert!(entry.is_dir());
    drop(reader);

    // A hit refreshed the seal recently: the entry is not expired by age.
    fs::File::open(&seal).unwrap().set_modified(now).unwrap();
    let kept = gc_direct_cas_at(&roots, u64::MAX, 30, now).unwrap();
    assert_eq!(kept.removed_entries, 0);
    assert!(entry.is_dir());
    assert!(!orphan_seal.exists(), "seal without an entry is removed");

    // Once both are old the entry and its seal go together.
    fs::File::open(&seal).unwrap().set_modified(old).unwrap();
    let gone = gc_direct_cas_at(&roots, u64::MAX, 30, now).unwrap();
    assert_eq!(gone.removed_entries, 1);
    assert!(!entry.exists());
    assert!(!seal.exists());
}

#[test]
fn perfile_buckets_are_collected_object_by_object() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("direct-cas");
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let old = now - Duration::from_secs(10 * 86_400);
    let objs = root.join("perfile-swift/objs");
    fs::create_dir_all(&objs).unwrap();
    for (name, mt) in [("a.o", old), ("b.o", now)] {
        let p = objs.join(name);
        fs::write(&p, vec![0u8; 1000]).unwrap();
        fs::File::open(&p).unwrap().set_modified(mt).unwrap();
    }
    fs::write(
        objs.join(xcloom_core::cas_entry::gate::PUBLISH_LOCK_NAME),
        b"",
    )
    .unwrap();

    // Over budget by one object: the older object goes, the bucket stays.
    let st = gc_direct_cas_at(std::slice::from_ref(&root), 1500, 0, now).unwrap();
    assert_eq!((st.removed_entries, st.total_bytes_before), (1, 2000));
    assert!(!objs.join("a.o").exists());
    assert!(objs.join("b.o").is_file());
    assert!(objs
        .join(xcloom_core::cas_entry::gate::PUBLISH_LOCK_NAME)
        .exists());
    assert_eq!(fs::read_dir(root.join(".trash")).unwrap().count(), 0);
}

#[test]
fn auto_gc_retries_on_the_next_build_when_a_root_was_busy() {
    let td = tempfile::tempdir().unwrap();
    let cache = td.path().join("cache");
    let global = td.path().join("global-direct-cas");
    let l1 = cache.join("cas-l1");
    fs::create_dir_all(&l1).unwrap();
    fs::create_dir_all(global.join("link")).unwrap();
    let mut p = policy(&[]);
    p.cas_max_bytes = 1 << 30;
    let now = SystemTime::now();
    let stamp = cache.join(".xcloom-auto-gc.stamp");

    let reader = xcloom_core::cas_entry::gate::shared(&global).unwrap();
    let v = maybe_auto_gc(&cache, &l1, Some(&global), &p, now);
    assert_eq!(v["direct_cas_roots_busy"], 1, "{v}");
    assert!(!stamp.exists());
    drop(reader);

    let v = maybe_auto_gc(&cache, &l1, Some(&global), &p, now);
    assert_eq!(v["direct_cas_roots_busy"], 0, "{v}");
    assert!(stamp.exists());
}
