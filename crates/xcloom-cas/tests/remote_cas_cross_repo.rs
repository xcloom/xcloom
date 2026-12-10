//! Integration tests for open-core HTTP L2 Remote Direct-CAS, cross-repo external SPM
//! dependency sharing, namespace isolation, and non-blocking bounded-flush background uploads.

use std::collections::BTreeMap;
use std::fs;
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use xcloom_cas::{
    compute_direct_cas_scope_plan, compute_project_scope_fingerprint, start_direct_cas_http_server,
    CasAuthToken, DirectCasHttpServerConfig, DirectCasPushRequest, DirectRemoteCasClient,
    DirectRemoteCasConfig, SpmAttributionContext,
};

#[tokio::test]
async fn cross_repo_shared_spm_pin_hits_cleanly_without_leaking_local_targets_or_false_hits() {
    let td = TempDir::new().unwrap();

    // Start real open-core HTTP L2 CAS server with Bearer auth & namespace pinning.
    let mut srv_cfg = DirectCasHttpServerConfig::new(
        td.path().join("cas-server-store"),
        "127.0.0.1:0".parse().unwrap(),
    );
    srv_cfg.tokens = vec![
        CasAuthToken::pinned("tok-org-a", "org-a", false),
        CasAuthToken::pinned("tok-org-b", "org-b", false),
    ];
    let mut srv = start_direct_cas_http_server(srv_cfg).await.unwrap();

    // Repo A ("IceCubesApp") pins `keychain-swift @ 5e1b02b6a9da...` + `repo-a-only`,
    // and also has a local SwiftPM package `IceCubesLocalKit` and private app `clang/*.o`.
    let repo_a = td.path().join("workspace-one/IceCubesApp");
    let pr_a = repo_a
        .join("IceCubesApp.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved");
    fs::create_dir_all(pr_a.parent().unwrap()).unwrap();
    fs::write(
        repo_a.join("IceCubesApp.xcodeproj/project.pbxproj"),
        "PRODUCT_BUNDLE_IDENTIFIER = com.example.icecubes;\n",
    )
    .unwrap();
    fs::write(
        &pr_a,
        r#"{
          "pins": [
            {
              "identity": "keychain-swift",
              "kind": "remoteSourceControl",
              "location": "https://github.com/evgenyneu/keychain-swift.git",
              "state": { "revision": "5e1b02b6a9da1234567890abcdef1234567890ab", "version": "24.0.0" }
            },
            {
              "identity": "repo-a-only",
              "kind": "remoteSourceControl",
              "location": "https://github.com/example/repo-a-only.git",
              "state": { "revision": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "version": "1.0.0" }
            }
          ],
          "version": 2
        }"#,
    )
    .unwrap();
    let local_pkg_a = repo_a.join("Packages/IceCubesLocalKit");
    fs::create_dir_all(&local_pkg_a).unwrap();
    fs::write(
        local_pkg_a.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "IceCubesLocalKit",
    targets: [.target(name: "IceCubesLocalCore")]
)
"#,
    )
    .unwrap();

    // External checkout for Repo A
    let sp_a = td.path().join("dd-a/SourcePackages");
    let kc_checkout = sp_a.join("checkouts/keychain-swift");
    fs::create_dir_all(&kc_checkout).unwrap();
    fs::write(
        kc_checkout.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "KeychainSwift",
    targets: [
        .target(name: "KeychainSwift"),
        .macro(name: "KeychainSwiftMacros")
    ]
)
"#,
    )
    .unwrap();

    // Repo B ("Swiftfin") at a completely different path with a different `.xcodeproj` and
    // different total pin graph, sharing ONLY `keychain-swift @ 5e1b02b6a9da...` (via SSH URL!).
    let repo_b = td.path().join("another-machine/Swiftfin");
    let pr_b =
        repo_b.join("Swiftfin.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved");
    fs::create_dir_all(pr_b.parent().unwrap()).unwrap();
    fs::write(
        repo_b.join("Swiftfin.xcodeproj/project.pbxproj"),
        "PRODUCT_BUNDLE_IDENTIFIER = org.jellyfin.swiftfin;\n",
    )
    .unwrap();
    fs::write(
        &pr_b,
        r#"{
          "pins": [
            {
              "identity": "keychain-swift",
              "kind": "remoteSourceControl",
              "location": "git@github.com:evgenyneu/keychain-swift.git",
              "state": { "revision": "5e1b02b6a9da1234567890abcdef1234567890ab", "version": "24.0.0" }
            },
            {
              "identity": "repo-b-only",
              "kind": "remoteSourceControl",
              "location": "https://github.com/example/repo-b-only.git",
              "state": { "revision": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "version": "3.0.0" }
            }
          ],
          "version": 3
        }"#,
    )
    .unwrap();

    // Repo C pins a DIFFERENT revision of `keychain-swift` -> MUST get 0 hits!
    let repo_c = td.path().join("third-machine/OtherApp");
    let pr_c =
        repo_c.join("OtherApp.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved");
    fs::create_dir_all(pr_c.parent().unwrap()).unwrap();
    fs::write(
        &pr_c,
        r#"{
          "pins": [
            {
              "identity": "keychain-swift",
              "kind": "remoteSourceControl",
              "location": "https://github.com/evgenyneu/keychain-swift.git",
              "state": { "revision": "9999999999999999999999999999999999999999", "version": "25.0.0" }
            }
          ],
          "version": 2
        }"#,
    )
    .unwrap();

    let fp_a = compute_project_scope_fingerprint(&repo_a, Some("IceCubesApp"));
    let fp_b = compute_project_scope_fingerprint(&repo_b, Some("Swiftfin"));
    let fp_c = compute_project_scope_fingerprint(&repo_c, Some("OtherApp"));

    let plan_a = compute_direct_cas_scope_plan(
        &repo_a,
        &fp_a,
        "project",
        "16C5032a",
        "swift 6.2",
        "22C150",
        "ios-simulator",
        "Debug",
        None,
    );
    let plan_b = compute_direct_cas_scope_plan(
        &repo_b,
        &fp_b,
        "project",
        "16C5032a",
        "swift 6.2",
        "22C150",
        "ios-simulator",
        "Debug",
        None,
    );
    let plan_c_diff_rev = compute_direct_cas_scope_plan(
        &repo_c,
        &fp_c,
        "project",
        "16C5032a",
        "swift 6.2",
        "22C150",
        "ios-simulator",
        "Debug",
        None,
    );
    let plan_b_diff_sdk = compute_direct_cas_scope_plan(
        &repo_b,
        &fp_b,
        "project",
        "16C5032a",
        "swift 6.2",
        "22D999",
        "ios-simulator",
        "Debug",
        None,
    );
    let plan_b_diff_flags = compute_direct_cas_scope_plan(
        &repo_b,
        &fp_b,
        "project",
        "16C5032a",
        "swift 6.2",
        "22C150",
        "ios-simulator",
        "Debug",
        Some("custom-flag-hash-123"),
    );

    // Populate Repo A's local CAS after its cold build:
    // - External KeychainSwift spm-mod + spm-dump + host-macro
    // - Repo-local IceCubesLocalCore spm-mod
    // - Repo-local app clang/*.o
    let cas_a = td.path().join("cas-a");
    let k_ext_mod = "1111111111111111111111111111111111111111111111111111111111111111";
    let k_ext_macro = "2222222222222222222222222222222222222222222222222222222222222222";
    let k_ext_dump = "3333333333333333333333333333333333333333333333333333333333333333.json";
    let k_local_mod = "4444444444444444444444444444444444444444444444444444444444444444";
    let k_app_clang = "5555555555555555555555555555555555555555555555555555555555555555.o";

    fs::create_dir_all(cas_a.join("spm-mod").join(k_ext_mod)).unwrap();
    fs::write(
        cas_a.join("spm-mod").join(k_ext_mod).join("spm-meta.json"),
        r#"{"key":"1111","module_name":"KeychainSwift"}"#,
    )
    .unwrap();
    fs::write(
        cas_a
            .join("spm-mod")
            .join(k_ext_mod)
            .join("libKeychainSwift.a"),
        b"precompiled-keychain-swift-archive",
    )
    .unwrap();

    fs::create_dir_all(cas_a.join("host-macros").join(k_ext_macro).join("staged")).unwrap();
    fs::write(
        cas_a
            .join("host-macros")
            .join(k_ext_macro)
            .join("staged")
            .join("KeychainSwiftMacros"),
        b"macro-exec-bytes",
    )
    .unwrap();

    fs::create_dir_all(cas_a.join("spm-dump")).unwrap();
    fs::write(
        cas_a.join("spm-dump").join(k_ext_dump),
        r#"{"name":"KeychainSwift","dependencies":[],"targets":[{"name":"KeychainSwift"}]}"#,
    )
    .unwrap();

    fs::create_dir_all(cas_a.join("spm-mod").join(k_local_mod)).unwrap();
    fs::write(
        cas_a
            .join("spm-mod")
            .join(k_local_mod)
            .join("spm-meta.json"),
        r#"{"key":"4444","module_name":"IceCubesLocalCore"}"#,
    )
    .unwrap();
    fs::write(
        cas_a
            .join("spm-mod")
            .join(k_local_mod)
            .join("libIceCubesLocalCore.a"),
        b"private-repo-a-secret-lib",
    )
    .unwrap();

    fs::create_dir_all(cas_a.join("clang")).unwrap();
    fs::write(
        cas_a.join("clang").join(k_app_clang),
        b"private-repo-a-app-object",
    )
    .unwrap();

    // Push from Repo A under tenant `org-a`.
    let mut cfg_org_a = DirectRemoteCasConfig::new(&srv.base_url);
    cfg_org_a.bearer_token = Some("tok-org-a".into());
    let client_a = DirectRemoteCasClient::new(cfg_org_a).unwrap();

    let push_stats = client_a
        .push_after_build_request(&DirectCasPushRequest {
            cas_dir: cas_a.clone(),
            global_cas_dir: None,
            global_modified_since: None,
            project_scope_key: Some(plan_a.project_scope_key.clone()),
            package_resolved_scope_key: plan_a.package_resolved_scope_key.clone(),
            prior_manifest_entries: BTreeMap::new(),
            used_global_entries: Vec::new(),
            spm_attribution: Some(SpmAttributionContext {
                repo_root: repo_a.clone(),
                cloned_source_packages_dirs: vec![sp_a.clone()],
                spm_pin_scopes: plan_a.spm_pin_scopes.clone(),
            }),
        })
        .await
        .unwrap();

    assert_eq!(push_stats.remote_cas_pushed, 5);
    assert_eq!(push_stats.spm_pin_manifests_published, 1);
    assert_eq!(
        push_stats.spm_pin_entries_published, 3,
        "only the 3 external KeychainSwift entries (spm-mod, host-macros, spm-dump) may be published to shared per-pin scope"
    );

    // Cold Repo B (same tenant `org-a`) prefetches into a completely empty CAS dir.
    let cas_b = td.path().join("cas-b");
    let (pull_b, _) = client_a
        .prefetch_scopes(&plan_b.all_prefetch_scope_keys(), &cas_b, None)
        .await
        .unwrap();
    assert_eq!(
        pull_b.remote_cas_pulled, 3,
        "Repo B must pull all 3 shared KeychainSwift artifacts from Repo A"
    );
    assert_eq!(
        fs::read(
            cas_b
                .join("spm-mod")
                .join(k_ext_mod)
                .join("libKeychainSwift.a")
        )
        .unwrap(),
        b"precompiled-keychain-swift-archive"
    );
    assert!(cas_b
        .join("host-macros")
        .join(k_ext_macro)
        .join("staged/KeychainSwiftMacros")
        .is_file());
    assert!(cas_b.join("spm-dump").join(k_ext_dump).is_file());
    assert!(
        !cas_b.join("spm-mod").join(k_local_mod).exists(),
        "Repo A's local SwiftPM module MUST NEVER leak into Repo B"
    );
    assert!(
        !cas_b.join("clang").join(k_app_clang).exists(),
        "Repo A's app clang/*.o MUST NEVER leak into Repo B"
    );

    // Zero false hits when pin revision, SDK build version, build flags, or tenant namespace differ!
    for (label, scopes, client_override) in [
        (
            "different revision",
            plan_c_diff_rev.all_prefetch_scope_keys(),
            None,
        ),
        (
            "different SDK build",
            plan_b_diff_sdk.all_prefetch_scope_keys(),
            None,
        ),
        (
            "different build flags",
            plan_b_diff_flags.all_prefetch_scope_keys(),
            None,
        ),
        (
            "different tenant namespace",
            plan_b.all_prefetch_scope_keys(),
            Some({
                let mut c = DirectRemoteCasConfig::new(&srv.base_url);
                c.bearer_token = Some("tok-org-b".into());
                DirectRemoteCasClient::new(c).unwrap()
            }),
        ),
    ] {
        let cas_neg = td
            .path()
            .join(format!("cas-neg-{}", label.replace(' ', "_")));
        let cli = client_override.as_ref().unwrap_or(&client_a);
        let (pull_neg, _) = cli.prefetch_scopes(&scopes, &cas_neg, None).await.unwrap();
        assert_eq!(
            pull_neg.remote_cas_pulled, 0,
            "zero false hits required for case: {label}"
        );
    }

    // Verify server /metrics reflects real hits and bytes served.
    let snap = srv.metrics_snapshot();
    assert_eq!(snap.blob_hits, 3);
    assert!(snap.bytes_served > 0);
    assert!(snap.blob_hit_rate > 0.99);

    srv.shutdown().await;
}

#[tokio::test]
async fn background_push_handle_completes_fast_and_honors_bounded_flush_timeout() {
    let td = TempDir::new().unwrap();
    let cas = td.path().join("cas-bg");
    fs::create_dir_all(cas.join("clang")).unwrap();
    let key = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.o";
    fs::write(cas.join("clang").join(key), b"background-push-payload").unwrap();
    let scope = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    // 1. Fast open-core server: background push completes cleanly within generous timeout.
    let mut srv_cfg =
        DirectCasHttpServerConfig::new(td.path().join("srv-fast"), "127.0.0.1:0".parse().unwrap());
    srv_cfg.tokens = vec![CasAuthToken::read_write("tok-bg")];
    let mut srv = start_direct_cas_http_server(srv_cfg).await.unwrap();

    let mut cfg = DirectRemoteCasConfig::new(&srv.base_url);
    cfg.bearer_token = Some("tok-bg".into());
    let client = DirectRemoteCasClient::new(cfg).unwrap();

    let req = DirectCasPushRequest {
        cas_dir: cas.clone(),
        global_cas_dir: None,
        global_modified_since: None,
        project_scope_key: Some(scope.into()),
        package_resolved_scope_key: None,
        prior_manifest_entries: BTreeMap::new(),
        used_global_entries: Vec::new(),
        spm_attribution: None,
    };
    let handle = client.start_background_push(req.clone());
    let stats = handle
        .flush_bounded(Some(Duration::from_secs(10)))
        .await
        .unwrap();
    assert!(!stats.background_push_timed_out);
    assert_eq!(stats.remote_cas_pushed, 1);
    srv.shutdown().await;

    // 2. Deliberately stalled TCP server: bounded flush returns promptly with `background_push_timed_out == true`.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_addr = listener.local_addr().unwrap();
    let slow_srv = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 256];
            let _ = sock.read(&mut buf).await;
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    });

    let slow_client =
        DirectRemoteCasClient::new(DirectRemoteCasConfig::new(format!("http://{slow_addr}")))
            .unwrap();
    // Paused clock: while the upload waits on the stalled socket the runtime is idle, so Tokio
    // moves time straight to the earliest timer. The flush must end on its own 80 ms timer, not
    // on the server's 30 s stall or any later client timeout, whatever the host load.
    tokio::time::pause();
    let t0 = tokio::time::Instant::now();
    let slow_handle = slow_client.start_background_push(req);
    let slow_stats = slow_handle
        .flush_bounded(Some(Duration::from_millis(80)))
        .await
        .unwrap();
    let virtual_elapsed = t0.elapsed();
    assert!(
        slow_stats.background_push_timed_out,
        "stalled upload must report background_push_timed_out=true"
    );
    assert!(
        virtual_elapsed >= Duration::from_millis(80) && virtual_elapsed < Duration::from_secs(1),
        "bounded flush must end at its 80 ms bound (virtual time {virtual_elapsed:?})"
    );
    slow_srv.abort();
}

#[tokio::test]
async fn perfile_swift_and_appintents_buckets_sync_cleanly_over_remote_cas() {
    let td = TempDir::new().unwrap();
    let mut srv_cfg = DirectCasHttpServerConfig::new(
        td.path().join("srv-perfile"),
        "127.0.0.1:0".parse().unwrap(),
    );
    srv_cfg.tokens = vec![CasAuthToken::read_write("tok-pf")];
    let mut srv = start_direct_cas_http_server(srv_cfg).await.unwrap();

    let cas_a = td.path().join("cas-a");
    let cas_b = td.path().join("cas-b");
    let hex64 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let hex32 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let obj_key = format!("t1-{hex64}-{hex32}.o");
    let const_key = format!("t1-{hex64}-{hex32}.swiftconstvalues");
    let iface_key = format!("{hex64}.json");
    let env_key = hex32.to_string();
    let ai_key = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    fs::create_dir_all(cas_a.join("perfile-swift/objs")).unwrap();
    fs::create_dir_all(cas_a.join("perfile-swift/iface")).unwrap();
    fs::create_dir_all(cas_a.join("perfile-swift/env-seen")).unwrap();
    fs::create_dir_all(
        cas_a
            .join("appintents")
            .join(ai_key)
            .join("Metadata.appintents"),
    )
    .unwrap();

    fs::write(cas_a.join("perfile-swift/objs").join(&obj_key), b"swift-o").unwrap();
    fs::write(
        cas_a.join("perfile-swift/objs").join(&const_key),
        b"const-vals",
    )
    .unwrap();
    fs::write(cas_a.join("perfile-swift/iface").join(&iface_key), b"{}").unwrap();
    fs::write(cas_a.join("perfile-swift/env-seen").join(&env_key), b"1").unwrap();
    fs::write(
        cas_a
            .join("appintents")
            .join(ai_key)
            .join("Metadata.appintents/extract.actionsdata"),
        b"intents-meta",
    )
    .unwrap();

    let mut cfg = DirectRemoteCasConfig::new(&srv.base_url);
    cfg.bearer_token = Some("tok-pf".into());
    let cli = DirectRemoteCasClient::new(cfg).unwrap();
    let scope = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

    let pushed = cli
        .push_after_build(&cas_a, None, None, Some(scope), None, &BTreeMap::new())
        .await
        .unwrap();
    assert_eq!(pushed.remote_cas_pushed, 5);

    let (pulled, _) = cli
        .prefetch_scopes(&[scope.to_string()], &cas_b, None)
        .await
        .unwrap();
    assert_eq!(pulled.remote_cas_pulled, 5);
    assert_eq!(
        fs::read(cas_b.join("perfile-swift/objs").join(&obj_key)).unwrap(),
        b"swift-o"
    );
    assert_eq!(
        fs::read(cas_b.join("perfile-swift/objs").join(&const_key)).unwrap(),
        b"const-vals"
    );
    assert_eq!(
        fs::read(cas_b.join("perfile-swift/iface").join(&iface_key)).unwrap(),
        b"{}"
    );
    assert_eq!(
        fs::read(cas_b.join("perfile-swift/env-seen").join(&env_key)).unwrap(),
        b"1"
    );
    assert_eq!(
        fs::read(
            cas_b
                .join("appintents")
                .join(ai_key)
                .join("Metadata.appintents/extract.actionsdata")
        )
        .unwrap(),
        b"intents-meta"
    );

    srv.shutdown().await;
}
