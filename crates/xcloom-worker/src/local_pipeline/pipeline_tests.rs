use super::failed_direct_build_scheme;
use anyhow::anyhow;
use xcloom_direct::DirectBuildTarget;

#[tokio::test]
async fn output_reader_owns_the_build_lock_and_an_unusable_lock_prevents_cleanup() {
    use crate::{worktree_cache::ActivityLock, LocalBuildOptions};
    use std::fs;

    let temp = tempfile::tempdir().unwrap();
    let work = temp.path().join("work");
    let lock_path = temp.path().join("work.lock");
    let opts = LocalBuildOptions {
        repo_dir: temp.path().into(),
        work_dir_override: Some(work.clone()),
        cache_dir_override: Some(temp.path().join("cache")),
        derived_data_dir_override: Some(temp.path().join("dd")),
        mode: "build".into(),
        platform: "ios-simulator".into(),
        quiet: true,
        dry_run: true,
        ..Default::default()
    };

    // Stop at work directory preparation, before any toolchain invocation.
    fs::write(&work, b"occupied").unwrap();
    let mut reader = None;
    let err = super::run_local_pipeline_inner(opts.clone(), &mut reader)
        .await
        .unwrap_err();
    assert!(err.is::<std::io::Error>(), "{err:#}");
    assert!(reader.is_some());
    assert!(ActivityLock::try_exclusive(&lock_path).is_none());
    drop(reader);
    assert!(ActivityLock::try_exclusive(&lock_path).is_some());

    fs::remove_file(&work).unwrap();
    fs::create_dir(&work).unwrap();
    let previous = work.join("previous");
    fs::write(&previous, b"retained").unwrap();
    fs::remove_file(&lock_path).unwrap();
    fs::create_dir(&lock_path).unwrap();
    let err = super::run_local_pipeline(opts).await.unwrap_err();
    assert!(
        err.to_string().contains("cannot acquire build lock"),
        "{err:#}"
    );
    assert_eq!(fs::read(previous).unwrap(), b"retained");
}

#[test]
fn failed_spm_build_reports_the_target_it_was_building() {
    // The shape a standalone SwiftPM compile failure reaches the pipeline in: the compiler error,
    // the engine's target context, and outer contexts added on the way up.
    let err = anyhow!("swiftc (spm Hello) failed (exit 1):\nmain.swift:1:14: error: ...")
        .context(DirectBuildTarget {
            name: "Hello".into(),
        })
        .context("direct build");
    assert_eq!(failed_direct_build_scheme("", &err), "Hello");
    assert_eq!(failed_direct_build_scheme("  ", &err), "Hello");
    assert!(format!("{err:#}").contains("building Hello: swiftc (spm Hello) failed"));

    // A scheme the build was given wins; an error without a target leaves the scheme empty.
    assert_eq!(failed_direct_build_scheme("App", &err), "App");
    assert_eq!(failed_direct_build_scheme("", &anyhow!("link failed")), "");
}

#[test]
fn readonly_signing_probes_never_mutate_legacy_or_corrupt_store() {
    use super::super::ios_signing::should_use_keychainless_ios_build_signing;
    use super::probe_local_direct_device_signing;
    use crate::LocalBuildOptions;
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::{Path, PathBuf};
    use xcloom_core::config::ApplePlatform;

    fn snapshot_tree(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
        fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
            let mut entries: Vec<_> = fs::read_dir(dir).unwrap().map(|e| e.unwrap()).collect();
            entries.sort_by_key(|e| e.file_name());
            for entry in entries {
                let p = entry.path();
                let rel = p.strip_prefix(base).unwrap().to_path_buf();
                if p.is_dir() {
                    out.insert(rel, Vec::new());
                    walk(base, &p, out);
                } else {
                    out.insert(rel, fs::read(&p).unwrap());
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(root, root, &mut out);
        out
    }

    let _env = xcloom_test_support::EnvGuard::cleared(&[
        "XCLOOM_PROVISIONING_CACHE_DIR",
        "XCLOOM_CACHE_DIR",
        "XCLOOM_LOCAL_CACHE_DIR",
    ]);
    let tmp = tempfile::tempdir().unwrap();
    let cache_base = tmp.path().join("cache");
    let prov = cache_base.join("provisioning");
    let corrupt_dir = prov.join("TEAMCORR01");
    fs::create_dir_all(&corrupt_dir).unwrap();

    // Pending legacy flat store + corrupt team manifest: both would be mutated on disk if a probe
    // called the authoritative migrating/quarantining resolver.
    fs::write(prov.join("manifest.json"), r#"{"certs":[],"profiles":{}}"#).unwrap();
    fs::write(corrupt_dir.join("manifest.json"), "{not valid json").unwrap();

    let proj = tmp.path().join("Demo.xcodeproj");
    fs::create_dir_all(&proj).unwrap();
    fs::write(
        proj.join("project.pbxproj"),
        "// !$*UTF8*$!\n{ archiveVersion = 1; objects = { 1 = { isa = XCBuildConfiguration; name = Debug; buildSettings = { PRODUCT_BUNDLE_IDENTIFIER = com.example.ro; DEVELOPMENT_TEAM = TEAMCORR01; }; }; 2 = { isa = XCConfigurationList; buildConfigurations = (1); defaultConfigurationName = Debug; }; 3 = { isa = PBXNativeTarget; name = Demo; productType = \"com.apple.product-type.application\"; buildConfigurationList = 2; buildPhases = (); dependencies = (); }; 4 = { isa = PBXProject; targets = (3); buildConfigurationList = 2; }; }; rootObject = 4; }\n",
    )
    .unwrap();

    let before = snapshot_tree(&prov);

    #[cfg(unix)]
    let set_dir_mode = |mode: u32| {
        use std::os::unix::fs::PermissionsExt;
        for dir in [&corrupt_dir, &prov] {
            fs::set_permissions(dir, fs::Permissions::from_mode(mode)).unwrap();
        }
    };
    #[cfg(unix)]
    set_dir_mode(0o500);

    let opts = LocalBuildOptions {
        mode: "build".into(),
        platform: "ios".into(),
        ..Default::default()
    };
    let bundle_ids = vec!["com.example.ro".to_string()];

    let mut hits = Vec::new();
    for team in ["TEAMCORR01", ""] {
        hits.push(should_use_keychainless_ios_build_signing(
            &opts,
            ApplePlatform::Ios,
            team,
            &bundle_ids,
            Some(&prov),
        ));
        for mode in ["build", "archive"] {
            let (store_hit, resolved_team) = probe_local_direct_device_signing(
                &cache_base,
                tmp.path(),
                None,
                "Demo",
                "Debug",
                ApplePlatform::Ios,
                mode,
                team,
            );
            hits.push(store_hit);
            assert_eq!(resolved_team, "TEAMCORR01");
        }
    }

    let after = snapshot_tree(&prov);
    #[cfg(unix)]
    set_dir_mode(0o700);

    assert!(
        hits.iter().all(|&h| !h),
        "legacy/corrupt store must not falsely report a ready signing bundle"
    );
    assert_eq!(
        before, after,
        "probe_local_direct_device_signing and should_use_keychainless_ios_build_signing must perform zero filesystem writes, migrations, or quarantines"
    );
    assert!(xcloom_asc::legacy_flat_store_pending(&prov));
    assert!(!prov.join(".provision.lock").exists());

    // Part 2: A valid pending legacy flat store under 0500 permissions MUST return true for BOTH
    // `should_use_keychainless_ios_build_signing` and `probe_local_direct_device_signing` while
    // performing ZERO filesystem writes/migrations (so neither --dry-run nor real builds strand
    // legacy users).
    let leg_cache = tmp.path().join("legacy-valid-cache");
    let leg_prov = leg_cache.join("provisioning");
    fs::create_dir_all(&leg_prov).unwrap();
    let leg_team = "TEAMLEG999";
    let leg_bid = "com.example.ro";
    let leg_key = xcloom_sign::der_cms::CodeSignPrivateKey::generate_p256();
    let leg_cert = xcloom_sign::der_cms::build_self_signed_x509_cert_with_ou_der(
        &leg_key,
        909,
        "Apple Development: Legacy Valid (TEAMLEG999)",
        leg_team,
        "US",
        -3600,
        86_400 * 180,
    )
    .unwrap();
    let mut prof_dict = plist::Dictionary::new();
    prof_dict.insert("UUID".into(), plist::Value::String("leg-uuid-909".into()));
    prof_dict.insert("Name".into(), plist::Value::String("Legacy Dev".into()));
    prof_dict.insert(
        "TeamIdentifier".into(),
        plist::Value::Array(vec![plist::Value::String(leg_team.into())]),
    );
    prof_dict.insert(
        "ApplicationIdentifierPrefix".into(),
        plist::Value::Array(vec![plist::Value::String(leg_team.into())]),
    );
    prof_dict.insert(
        "ExpirationDate".into(),
        plist::Value::Date(plist::Date::from(
            std::time::SystemTime::now() + std::time::Duration::from_secs(86_400 * 90),
        )),
    );
    prof_dict.insert(
        "DeveloperCertificates".into(),
        plist::Value::Array(vec![plist::Value::Data(leg_cert.clone())]),
    );
    prof_dict.insert(
        "ProvisionedDevices".into(),
        plist::Value::Array(vec![plist::Value::String("UDID-909".into())]),
    );
    let mut ent = plist::Dictionary::new();
    ent.insert(
        "application-identifier".into(),
        plist::Value::String(format!("{leg_team}.{leg_bid}")),
    );
    ent.insert("get-task-allow".into(), plist::Value::Boolean(true));
    prof_dict.insert("Entitlements".into(), plist::Value::Dictionary(ent));
    let mut xml = Vec::new();
    plist::Value::Dictionary(prof_dict)
        .to_writer_xml(&mut xml)
        .unwrap();
    let leg_prof = xcloom_test_support::cms_signed_data(&xml);
    fs::write(leg_prov.join("leg.cer"), &leg_cert).unwrap();
    fs::write(
        leg_prov.join("leg.key.pem"),
        leg_key.to_pkcs8_pem().unwrap().as_str(),
    )
    .unwrap();
    fs::write(leg_prov.join("leg.mobileprovision"), &leg_prof).unwrap();
    fs::write(
        leg_prov.join("manifest.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "certs": [{
                "certificate_id": "CERT_LEG_909",
                "certificate_type": "IOS_DEVELOPMENT",
                "cert_file": "leg.cer",
                "key_file": "leg.key.pem",
                "p12_file": ""
            }],
            "profiles": {
                "development:com.example.ro": "leg.mobileprovision"
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let leg_before = snapshot_tree(&leg_prov);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&leg_prov, fs::Permissions::from_mode(0o500)).unwrap();
    }

    let kc_hit = should_use_keychainless_ios_build_signing(
        &opts,
        ApplePlatform::Ios,
        leg_team,
        &bundle_ids,
        Some(&leg_prov),
    );
    let (probe_hit, probe_team) = probe_local_direct_device_signing(
        &leg_cache,
        tmp.path(),
        None,
        "Demo",
        "Debug",
        ApplePlatform::Ios,
        "build",
        leg_team,
    );

    let leg_after = snapshot_tree(&leg_prov);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&leg_prov, fs::Permissions::from_mode(0o700)).unwrap();
    }

    assert!(
        kc_hit,
        "valid pending legacy flat store must still enable keychainless signing in read-only probe"
    );
    assert!(
        probe_hit,
        "valid pending legacy flat store must report store_hit=true in read-only probe"
    );
    assert_eq!(probe_team, leg_team);
    assert_eq!(
        leg_before, leg_after,
        "matching legacy flat store in read-only probe must still perform zero disk mutations"
    );
    assert!(xcloom_asc::legacy_flat_store_pending(&leg_prov));
    assert!(!leg_prov.join(".provision.lock").exists());
}

#[test]
fn product_reuse_request_digest_distinguishes_source_tags_and_hot_ready_variants() {
    use super::build_product_reuse_request_parts;
    use crate::{product_reuse, LocalBuildOptions};
    use std::collections::HashMap;
    use std::fs;

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("App.swift"), "let x = 1\n").unwrap();
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "test@example.com"][..],
        &["config", "user.name", "Test"][..],
        &["add", "App.swift"][..],
        &["commit", "-q", "-m", "init"][..],
    ] {
        let st = std::process::Command::new("git")
            .args(args)
            .current_dir(&repo)
            .status()
            .unwrap();
        assert!(st.success(), "git {args:?} failed");
    }
    let tree = product_reuse::tree_fingerprint_with_snapshot_store(&repo, None).unwrap();
    let dd = td.path().join("dd");
    let env = HashMap::new();

    let plain = LocalBuildOptions {
        mode: "build".into(),
        scheme: "Demo".into(),
        platform: "ios".into(),
        ..Default::default()
    };
    let tagged = LocalBuildOptions {
        source_tags: true,
        ..plain.clone()
    };
    let hot = LocalBuildOptions {
        hot_ready: true,
        ..plain.clone()
    };

    let d_plain = product_reuse::request_digest_from_tree(
        &tree,
        &build_product_reuse_request_parts(&plain, None, &env, &[], "27B52", &dd),
    );
    let d_tagged = product_reuse::request_digest_from_tree(
        &tree,
        &build_product_reuse_request_parts(&tagged, None, &env, &[], "27B52", &dd),
    );
    let d_hot = product_reuse::request_digest_from_tree(
        &tree,
        &build_product_reuse_request_parts(&hot, None, &env, &[], "27B52", &dd),
    );
    assert_ne!(
        d_plain, d_tagged,
        "source_tags: false vs true must never share a product_reuse digest"
    );
    assert_ne!(
        d_plain, d_hot,
        "hot_ready: false vs true must never share a product_reuse digest"
    );
    assert_ne!(d_tagged, d_hot);
}

#[test]
fn worker_implicit_dynamic_flag_isolates_variant_without_enabling_direct_resource_hot_ready() {
    use super::direct::apply_worker_hot_ready_direct_options;
    use crate::LocalBuildOptions;
    use xcloom_core::config::ApplePlatform;
    use xcloom_direct::{
        resource_hot_routing_gate, MacosDirectBuildOptions, ResourceHotGateInputs,
    };

    let opts = LocalBuildOptions {
        mode: "build".into(),
        scheme: "Demo".into(),
        platform: "ios-simulator".into(),
        hot_ready: false,
        extra_xcode_args: vec!["OTHER_SWIFT_FLAGS=-enable-implicit-dynamic".into()],
        ..Default::default()
    };
    let variant = opts.effective_build_variant();
    assert!(
        variant.hot_ready,
        "variant work-dir isolation must still separate -enable-implicit-dynamic builds"
    );

    let mut direct_opts =
        MacosDirectBuildOptions::new("/tmp/Demo.xcodeproj", "/tmp/work", "/tmp/cache");
    apply_worker_hot_ready_direct_options(&opts, &variant, &mut direct_opts);
    assert!(
        !direct_opts.hot_ready,
        "OTHER_SWIFT_FLAGS=-enable-implicit-dynamic must NEVER turn on direct_opts.hot_ready"
    );
    assert!(
        !resource_hot_routing_gate(&ResourceHotGateInputs {
            is_debug: true,
            explicit_hot_ready: direct_opts.hot_ready,
            generate_dsyms: false,
            is_appex: false,
            is_test_bundle: false,
            is_external_pkg: false,
            disabled_by_env: false,
            swift_at_least_6_2: true,
            platform: ApplePlatform::IosSimulator,
        }),
        "resource_hot_routing_gate must stay OFF when only OTHER_SWIFT_FLAGS sets -enable-implicit-dynamic"
    );

    let explicit_opts = LocalBuildOptions {
        hot_ready: true,
        ..opts
    };
    let explicit_variant = explicit_opts.effective_build_variant();
    let mut explicit_direct_opts =
        MacosDirectBuildOptions::new("/tmp/Demo.xcodeproj", "/tmp/work", "/tmp/cache");
    apply_worker_hot_ready_direct_options(
        &explicit_opts,
        &explicit_variant,
        &mut explicit_direct_opts,
    );
    assert!(explicit_direct_opts.hot_ready);
}

#[test]
fn post_build_bundle_invariants_guard_falls_back_in_auto_and_fails_nonzero_in_direct() {
    use super::super::archive_check::{
        check_direct_app_invariants_pre_publish, PrePublishInvariantsOutcome,
    };
    use super::{evaluate_direct_post_build_invariants, DirectInvariantFallbackError};
    use crate::LocalBuildEngine;
    use serde_json::json;
    use std::fs;
    use std::path::Path;

    let td = tempfile::tempdir().unwrap();

    let minimal_macho = || {
        let mut buf = Vec::with_capacity(32);
        buf.extend_from_slice(&0xfeedfacfu32.to_le_bytes()); // MH_MAGIC_64
        buf.extend_from_slice(&0x0100000cu32.to_le_bytes()); // CPU_TYPE_ARM64
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
        buf.extend_from_slice(&[0u8; 16]);
        buf
    };

    // Helper to build a minimal valid or broken `.app` bundle on disk.
    let write_app = |dir: &Path, unexpanded_macro: bool, broken_watch: bool| {
        fs::create_dir_all(dir).unwrap();
        let bid = if unexpanded_macro {
            "$(PRODUCT_BUNDLE_IDENTIFIER)"
        } else {
            "com.example.demo"
        };
        let mut info = plist::Dictionary::new();
        info.insert(
            "CFBundleIdentifier".into(),
            plist::Value::String(bid.into()),
        );
        info.insert(
            "CFBundleExecutable".into(),
            plist::Value::String("Demo".into()),
        );
        info.insert(
            "CFBundleSupportedPlatforms".into(),
            plist::Value::Array(vec![plist::Value::String("iPhoneSimulator".into())]),
        );
        plist::Value::Dictionary(info)
            .to_file_xml(dir.join("Info.plist"))
            .unwrap();
        fs::write(dir.join("Demo"), minimal_macho()).unwrap();
        if broken_watch {
            let watch_dir = dir.join("Watch/DemoWatch.app");
            fs::create_dir_all(&watch_dir).unwrap();
            let mut winfo = plist::Dictionary::new();
            winfo.insert(
                "CFBundleIdentifier".into(),
                plist::Value::String("com.example.demo.watchkitapp".into()),
            );
            winfo.insert(
                "CFBundleExecutable".into(),
                plist::Value::String("DemoWatch".into()),
            );
            winfo.insert(
                "WKCompanionAppBundleIdentifier".into(),
                plist::Value::String("com.other.wrong".into()),
            );
            plist::Value::Dictionary(winfo)
                .to_file_xml(watch_dir.join("Info.plist"))
                .unwrap();
            fs::write(watch_dir.join("DemoWatch"), minimal_macho()).unwrap();
        }
    };

    // 1. Healthy bundle passes cleanly under Auto and attaches `bundle_invariants.ok == true`.
    let good_app = td.path().join("Good.app");
    write_app(&good_app, false, false);
    let mut good_val = json!({
        "status": "succeeded",
        "app_path": good_app.to_string_lossy(),
        "warnings": [],
    });
    assert_eq!(
        evaluate_direct_post_build_invariants(
            LocalBuildEngine::Auto,
            "build",
            false,
            &mut good_val
        ),
        None
    );
    assert_eq!(good_val["bundle_invariants"]["ok"], json!(true));
    assert!(good_app.is_dir(), "healthy .app must be preserved");

    // 2. Broken bundle under `--engine auto`: discards the broken `.app` and returns fallback reason.
    let bad_auto_app = td.path().join("BadAuto.app");
    write_app(&bad_auto_app, true, true);
    let mut bad_auto_val = json!({
        "status": "succeeded",
        "app_path": bad_auto_app.to_string_lossy(),
        "warnings": [],
    });
    let reason = evaluate_direct_post_build_invariants(
        LocalBuildEngine::Auto,
        "build",
        false,
        &mut bad_auto_val,
    )
    .expect("broken .app under Auto must trigger xcodebuild fallback");
    assert!(
        reason.contains("direct post-build invariant failed:") && reason.contains("INV-"),
        "unexpected fallback reason: {reason}"
    );
    assert!(
        !bad_auto_app.exists(),
        "broken Direct .app must be removed before falling back to xcodebuild"
    );

    // 3. Broken bundle under explicit `--engine direct`: preserves `.app` AND fails non-zero
    //    (`ok: false`, `status: "failed"`, `error.code == "bundle_invariant_failed"`).
    let bad_direct_app = td.path().join("BadDirect.app");
    write_app(&bad_direct_app, true, true);
    let mut bad_direct_val = json!({
        "status": "succeeded",
        "app_path": bad_direct_app.to_string_lossy(),
        "warnings": [],
    });
    assert_eq!(
        evaluate_direct_post_build_invariants(
            LocalBuildEngine::Direct,
            "build",
            false,
            &mut bad_direct_val
        ),
        None
    );
    assert_eq!(bad_direct_val["ok"], json!(false));
    assert_eq!(bad_direct_val["status"], json!("failed"));
    assert_eq!(
        bad_direct_val["error"]["code"],
        json!("bundle_invariant_failed")
    );
    assert_eq!(bad_direct_val["bundle_invariants"]["ok"], json!(false));
    assert!(
        bad_direct_app.is_dir(),
        "explicit direct build preserves .app for diagnosis"
    );
    let warnings = bad_direct_val["warnings"].as_array().unwrap();
    assert!(
        warnings
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("INV-007")),
        "expected INV-007 unexpanded macro warning, got {warnings:?}"
    );
    assert!(
        warnings
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("INV-003")),
        "expected INV-003 watch companion mismatch warning, got {warnings:?}"
    );

    // 4. Fail-closed on missing `.app` path when `status == "succeeded"` in build mode.
    let missing_app = td.path().join("Missing.app");
    let mut missing_auto = json!({
        "status": "succeeded",
        "app_path": missing_app.to_string_lossy(),
        "warnings": [],
    });
    let missing_reason = evaluate_direct_post_build_invariants(
        LocalBuildEngine::Auto,
        "build",
        false,
        &mut missing_auto,
    )
    .expect("missing .app under Auto must fail closed into fallback");
    assert!(missing_reason.contains("expected .app bundle directory missing"));

    let mut missing_direct = json!({
        "status": "succeeded",
        "app_path": missing_app.to_string_lossy(),
        "warnings": [],
    });
    assert_eq!(
        evaluate_direct_post_build_invariants(
            LocalBuildEngine::Direct,
            "build",
            false,
            &mut missing_direct
        ),
        None
    );
    assert_eq!(missing_direct["status"], json!("failed"));
    assert_eq!(
        missing_direct["error"]["code"],
        json!("bundle_invariant_failed")
    );

    // 5. Archive mode is validated pre-commit inside `direct.rs` (via `check_direct_app_invariants_pre_publish`),
    //    never post-commit by `pipeline.rs` (so `--archive-out` is never half-deleted).
    let staged_archive = td.path().join("Demo.staged.xcarchive");
    let staged_app = staged_archive.join("Products/Applications/Demo.app");
    write_app(&staged_app, true, false);
    let archive_out_sentinel = td.path().join("Out.xcarchive");
    fs::create_dir_all(&archive_out_sentinel).unwrap();
    fs::write(archive_out_sentinel.join("sentinel.txt"), b"keep-existing").unwrap();
    let err = check_direct_app_invariants_pre_publish(
        &staged_app,
        LocalBuildEngine::Auto,
        Some(&staged_archive),
    )
    .err()
    .expect("broken staged archive under Auto must return DirectInvariantFallbackError");
    assert!(
        DirectInvariantFallbackError::find(&err).is_some(),
        "expected typed DirectInvariantFallbackError, got {err:#}"
    );
    assert!(
        !staged_archive.exists(),
        "failed staged archive must be removed before xcodebuild fallback"
    );
    assert_eq!(
        fs::read(archive_out_sentinel.join("sentinel.txt")).unwrap(),
        b"keep-existing",
        "existing --archive-out must stay intact before fallback"
    );

    // Under explicit Direct, broken staged archive reports DirectFailed without panicking.
    write_app(&staged_app, true, false);
    match check_direct_app_invariants_pre_publish(
        &staged_app,
        LocalBuildEngine::Direct,
        Some(&staged_archive),
    )
    .unwrap()
    {
        PrePublishInvariantsOutcome::DirectFailed { report, message } => {
            assert!(report.is_some_and(|r| !r.ok));
            assert!(message.contains("INV-007"));
        }
        _ => panic!("expected DirectFailed for broken staged archive under Direct"),
    }

    // Archive-mode `evaluate_direct_post_build_invariants` in pipeline.rs is a no-op so it never
    // deletes an already-committed archive's `.app`.
    let mut committed_archive_val = json!({
        "status": "succeeded",
        "app_path": staged_app.to_string_lossy(),
        "warnings": [],
    });
    assert_eq!(
        evaluate_direct_post_build_invariants(
            LocalBuildEngine::Auto,
            "archive",
            false,
            &mut committed_archive_val
        ),
        None
    );
    assert!(staged_app.is_dir());
}
