use super::*;
use crate::direct_remote::DirectRemoteCasConfig;
use crate::http_server::{
    start_direct_cas_http_server, CasAuthToken, DirectCasHttpServerConfig,
    DirectCasHttpServerHandle,
};
use std::os::unix::fs::PermissionsExt;
use tempfile::TempDir;

const LIMITS: AppTreeLimits = AppTreeLimits {
    max_entries: 1000,
    max_file_bytes: 64 * 1024 * 1024,
    max_total_bytes: 256 * 1024 * 1024,
};

async fn server(root: &Path) -> DirectCasHttpServerHandle {
    let mut cfg =
        DirectCasHttpServerConfig::new(root.join("store"), "127.0.0.1:0".parse().unwrap());
    cfg.tokens = vec![
        CasAuthToken::pinned("tok-rw", "team", false),
        CasAuthToken::pinned("tok-ro", "team", true),
    ];
    start_direct_cas_http_server(cfg).await.unwrap()
}

fn client(srv: &DirectCasHttpServerHandle, token: &str) -> DirectRemoteCasClient {
    let mut cfg = DirectRemoteCasConfig::new(srv.base_url.clone());
    cfg.bearer_token = Some(token.into());
    cfg.zstd_level = 1;
    DirectRemoteCasClient::new(cfg).unwrap()
}

/// A small bundle with nested directories, an executable, a large asset, two identical files,
/// an empty directory, and framework-style symlinks.
fn write_app(root: &Path) -> PathBuf {
    let app = root.join("Demo.app");
    let fw = app.join("Frameworks/Kit.framework");
    fs::create_dir_all(fw.join("Versions/A")).unwrap();
    fs::create_dir_all(app.join("Empty.lproj")).unwrap();
    fs::write(app.join("Info.plist"), b"<plist>demo</plist>").unwrap();
    fs::write(app.join("Demo"), b"\xcf\xfa\xed\xfe binary v1").unwrap();
    fs::set_permissions(app.join("Demo"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(app.join("Assets.car"), vec![7u8; 300 * 1024]).unwrap();
    fs::write(app.join("Copy.txt"), b"same bytes").unwrap();
    fs::write(fw.join("Versions/A/Kit"), b"kit binary").unwrap();
    fs::write(fw.join("Versions/A/Same.txt"), b"same bytes").unwrap();
    std::os::unix::fs::symlink("A", fw.join("Versions/Current")).unwrap();
    std::os::unix::fs::symlink("Versions/Current/Kit", fw.join("Kit")).unwrap();
    app
}

fn sha_of(m: &AppTreeManifest, path: &str) -> String {
    m.entries
        .iter()
        .find_map(|e| match e {
            AppTreeEntry::File {
                path: p, sha256, ..
            } if p == path => Some(sha256.clone()),
            _ => None,
        })
        .unwrap()
}

fn leftovers(dir: &Path) -> Vec<String> {
    fs::read_dir(dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n.starts_with(".xcloom-app"))
                .collect()
        })
        .unwrap_or_default()
}

#[tokio::test]
async fn push_then_pull_moves_only_missing_files_and_rebuilds_the_exact_tree() {
    let td = TempDir::new().unwrap();
    let mut srv = server(td.path()).await;
    let src = write_app(&td.path().join("src"));
    let worker = client(&srv, "tok-rw");
    let reader = client(&srv, "tok-ro");
    let scratch = td.path().join("scratch");
    let cas = td.path().join("cas");

    let pushed = worker.push_app_tree(&src, "b1", &scratch).await.unwrap();
    assert_eq!(pushed.files, 6);
    assert_eq!(pushed.unique_blobs, 5, "two identical files upload once");
    assert_eq!(pushed.uploaded_blobs, 5);

    // Cold pull: every blob comes from the server and the tree matches the source exactly
    // (paths, modes, sizes, sha256, symlink targets).
    let (app, cold) = reader
        .pull_app_tree("b1", &cas, &td.path().join("out1"), LIMITS)
        .await
        .unwrap();
    assert_eq!(app, td.path().join("out1/Demo.app"));
    assert_eq!(scan_app_tree(&app).unwrap(), scan_app_tree(&src).unwrap());
    assert_eq!((cold.local_hits, cold.fetched_blobs), (0, 5));

    // Warm pull of the same build: zero blob traffic, only the manifest request.
    let before = srv.metrics_snapshot().requests_total;
    let (app2, warm) = reader
        .pull_app_tree("b1", &cas, &td.path().join("out2"), LIMITS)
        .await
        .unwrap();
    assert_eq!(srv.metrics_snapshot().requests_total - before, 1);
    assert_eq!(
        (warm.local_hits, warm.fetched_blobs, warm.fetched_raw_bytes),
        (5, 0, 0)
    );
    assert_eq!(scan_app_tree(&app2).unwrap(), scan_app_tree(&src).unwrap());

    // One changed file: the worker uploads it alone and the client fetches it alone.
    let v2: &[u8] = b"\xcf\xfa\xed\xfe binary v2!";
    fs::write(src.join("Demo"), v2).unwrap();
    let v2_len = v2.len() as u64;
    let pushed2 = worker.push_app_tree(&src, "b2", &scratch).await.unwrap();
    assert_eq!(
        (pushed2.uploaded_blobs, pushed2.uploaded_raw_bytes),
        (1, v2_len)
    );
    let before = srv.metrics_snapshot().requests_total;
    let (app3, delta) = reader
        .pull_app_tree("b2", &cas, &td.path().join("out2"), LIMITS)
        .await
        .unwrap();
    assert_eq!(
        srv.metrics_snapshot().requests_total - before,
        2,
        "manifest + one fetch-batch"
    );
    assert_eq!(
        (
            delta.local_hits,
            delta.fetched_blobs,
            delta.fetched_raw_bytes
        ),
        (4, 1, v2_len)
    );
    // The previous bundle at the same destination is replaced, not merged into.
    assert_eq!(app3, app2);
    assert_eq!(scan_app_tree(&app3).unwrap(), scan_app_tree(&src).unwrap());
    assert!(leftovers(&td.path().join("out2")).is_empty());
    srv.shutdown().await;
}

#[tokio::test]
async fn a_blob_that_does_not_hash_to_its_key_fails_closed_and_leaves_no_bundle() {
    let td = TempDir::new().unwrap();
    let mut srv = server(td.path()).await;
    let src = write_app(&td.path().join("src"));
    let worker = client(&srv, "tok-rw");
    let reader = client(&srv, "tok-ro");
    let scratch = td.path().join("scratch");
    let cas = td.path().join("cas");
    let manifest = scan_app_tree(&src).unwrap();

    // A poisoned server blob: stored under Info.plist's key before the honest push, so the
    // push's missing-check skips it.
    let plist_sha = sha_of(&manifest, "Info.plist");
    let evil = td.path().join("evil");
    fs::write(&evil, b"<plist>evil</plist>").unwrap();
    worker
        .push_blob(APP_FILE_BUCKET, &plist_sha, &evil)
        .await
        .unwrap();
    worker.push_app_tree(&src, "b1", &scratch).await.unwrap();
    let out = td.path().join("out");
    let err = reader
        .pull_app_tree("b1", &cas, &out, LIMITS)
        .await
        .unwrap_err();
    assert_eq!(err.miss, AppTreeMiss::HashMismatch, "{err}");
    assert!(!out.join("Demo.app").exists());
    assert!(leftovers(&out).is_empty());
    // The bad entry left the local cache, so it is not reused.
    let entry = local_blob_path(&cas, APP_FILE_BUCKET, &plist_sha);
    assert_ne!(cas_entry::check(&entry), cas_entry::EntryState::Valid);

    // A local cache entry corrupted in place (same size, so its seal still passes).
    let td2 = TempDir::new().unwrap();
    let mut srv2 = server(td2.path()).await;
    client(&srv2, "tok-rw")
        .push_app_tree(&src, "b1", &scratch)
        .await
        .unwrap();
    let reader2 = client(&srv2, "tok-ro");
    let cas2 = td2.path().join("cas");
    reader2
        .pull_app_tree("b1", &cas2, &td2.path().join("ok"), LIMITS)
        .await
        .unwrap();
    let kit = local_blob_path(
        &cas2,
        APP_FILE_BUCKET,
        &sha_of(&manifest, "Frameworks/Kit.framework/Versions/A/Kit"),
    );
    let mut perms = fs::metadata(&kit).unwrap().permissions();
    perms.set_mode(0o644);
    fs::set_permissions(&kit, perms).unwrap();
    fs::write(&kit, b"kit BINARY").unwrap();
    let err = reader2
        .pull_app_tree("b1", &cas2, &td2.path().join("bad"), LIMITS)
        .await
        .unwrap_err();
    assert_eq!(err.miss, AppTreeMiss::HashMismatch, "{err}");
    assert!(!td2.path().join("bad/Demo.app").exists());
    // The next pull fetches the dropped entry again and succeeds.
    let (_, again) = reader2
        .pull_app_tree("b1", &cas2, &td2.path().join("bad"), LIMITS)
        .await
        .unwrap();
    assert_eq!(again.fetched_blobs, 1);
    srv.shutdown().await;
    srv2.shutdown().await;
}

#[tokio::test]
async fn misses_carry_distinct_reasons() {
    let td = TempDir::new().unwrap();
    let mut srv = server(td.path()).await;
    let src = write_app(&td.path().join("src"));
    let scratch = td.path().join("scratch");
    let cas = td.path().join("cas");
    let out = td.path().join("out");
    let reader = client(&srv, "tok-ro");
    let worker = client(&srv, "tok-rw");

    let err = reader
        .pull_app_tree("nope", &cas, &out, LIMITS)
        .await
        .unwrap_err();
    assert_eq!(err.miss, AppTreeMiss::ManifestMissing, "{err}");

    let err = client(&srv, "tok-wrong")
        .pull_app_tree("nope", &cas, &out, LIMITS)
        .await
        .unwrap_err();
    assert_eq!(err.miss, AppTreeMiss::AuthDenied, "{err}");

    assert!(reader.push_app_tree(&src, "b1", &scratch).await.is_err());

    // A manifest naming a file the server never received.
    let mut m = scan_app_tree(&src).unwrap();
    if let Some(AppTreeEntry::File { sha256, .. }) =
        m.entries.iter_mut().find(|e| e.path() == "Info.plist")
    {
        *sha256 = "ab".repeat(32);
    }
    worker.push_app_tree(&src, "b1", &scratch).await.unwrap();
    let forged = td.path().join("forged.json");
    fs::write(&forged, serde_json::to_vec(&m).unwrap()).unwrap();
    worker
        .push_blob(APP_MANIFEST_BUCKET, &app_manifest_key("b2"), &forged)
        .await
        .unwrap();
    let err = reader
        .pull_app_tree("b2", &cas, &out, LIMITS)
        .await
        .unwrap_err();
    assert_eq!(err.miss, AppTreeMiss::BlobMissing, "{err}");
    assert!(!out.join("Demo.app").exists());

    // An escaping manifest is refused before anything is fetched or written.
    let mut evil = scan_app_tree(&src).unwrap();
    evil.entries.push(AppTreeEntry::Symlink {
        path: "Frameworks/up".into(),
        target: "../../../../etc".into(),
    });
    fs::write(&forged, serde_json::to_vec(&evil).unwrap()).unwrap();
    worker
        .push_blob(APP_MANIFEST_BUCKET, &app_manifest_key("b3"), &forged)
        .await
        .unwrap();
    let err = reader
        .pull_app_tree("b3", &cas, &out, LIMITS)
        .await
        .unwrap_err();
    assert_eq!(err.miss, AppTreeMiss::InvalidManifest, "{err}");
    assert!(!out.join("Demo.app").exists());
    srv.shutdown().await;
}

#[test]
fn manifest_rules_reject_escapes_and_malformed_entries() {
    let file = |path: &str| AppTreeEntry::File {
        path: path.into(),
        mode: 0o644,
        size: 1,
        sha256: "0".repeat(64),
    };
    let dir = |path: &str| AppTreeEntry::Dir {
        path: path.into(),
        mode: 0o755,
    };
    let link = |path: &str, target: &str| AppTreeEntry::Symlink {
        path: path.into(),
        target: target.into(),
    };
    let ok = AppTreeManifest {
        format: APP_TREE_FORMAT,
        app_name: "A.app".into(),
        entries: vec![dir("F"), file("F/x"), link("F/y", "x"), link("z", "F/x")],
    };
    validate_app_tree(&ok, &LIMITS).unwrap();

    let with = |entries: Vec<AppTreeEntry>| AppTreeManifest {
        entries,
        ..ok.clone()
    };
    let named = |name: &str| AppTreeManifest {
        app_name: name.into(),
        ..ok.clone()
    };
    let cases = [
        ("parent dir", with(vec![file("../x")])),
        ("absolute", with(vec![file("/etc/passwd")])),
        ("dot-dot inside", with(vec![dir("F"), file("F/../x")])),
        ("dot component", with(vec![file("./x")])),
        ("trailing slash", with(vec![dir("F/")])),
        ("backslash", with(vec![file("a\\b")])),
        ("duplicate", with(vec![file("x"), file("x")])),
        ("child before its dir", with(vec![file("F/x"), dir("F")])),
        (
            "file under a symlink",
            with(vec![link("L", "."), file("L/x")]),
        ),
        (
            "escaping symlink",
            with(vec![dir("F"), link("F/e", "../../x")]),
        ),
        ("absolute symlink", with(vec![link("e", "/usr/lib")])),
        (
            "setuid mode",
            with(vec![AppTreeEntry::File {
                path: "x".into(),
                mode: 0o4755,
                size: 1,
                sha256: "0".repeat(64),
            }]),
        ),
        (
            "bad sha",
            with(vec![AppTreeEntry::File {
                path: "x".into(),
                mode: 0o644,
                size: 1,
                sha256: "Z".repeat(64),
            }]),
        ),
        (
            "file too large",
            with(vec![AppTreeEntry::File {
                path: "x".into(),
                mode: 0o644,
                size: LIMITS.max_file_bytes + 1,
                sha256: "0".repeat(64),
            }]),
        ),
        ("bundle name escapes", named("../A.app")),
        ("bundle name is not an app", named("A")),
        ("hidden bundle name", named(".app")),
        (
            "unknown format",
            AppTreeManifest {
                format: 2,
                ..ok.clone()
            },
        ),
    ];
    for (why, m) in cases {
        assert!(
            validate_app_tree(&m, &LIMITS).is_err(),
            "{why} must be refused"
        );
    }
    let too_many = AppTreeLimits {
        max_entries: 3,
        ..LIMITS
    };
    assert!(validate_app_tree(&ok, &too_many).is_err());
    let small_total = AppTreeLimits {
        max_total_bytes: 0,
        ..LIMITS
    };
    assert!(validate_app_tree(&ok, &small_total).is_err());
}

#[test]
fn http_status_and_transport_errors_classify_before_the_default() {
    let status = |code: u16| -> anyhow::Error {
        anyhow::Error::from(DirectCasHttpStatus::new(
            "POST",
            "http://x/v1/direct-cas/blobs/fetch-batch",
            StatusCode::from_u16(code).unwrap(),
            String::new(),
        ))
        .context("fetching app files")
    };
    for (code, want) in [
        (401, AppTreeMiss::AuthDenied),
        (403, AppTreeMiss::AuthDenied),
        (500, AppTreeMiss::ServerError),
        (502, AppTreeMiss::ServerError),
    ] {
        assert_eq!(
            AppTreeMiss::classify(&status(code), AppTreeMiss::BlobMissing),
            want
        );
    }
    assert_eq!(
        AppTreeMiss::classify(&anyhow!("decode"), AppTreeMiss::InvalidManifest),
        AppTreeMiss::InvalidManifest
    );
    // Zstd reports a non-Zstd body as an io::Error; the integrity tag wins over local I/O.
    let bad_frame = DirectCasIntegrity::tag(
        anyhow::Error::from(std::io::Error::other("Unknown frame descriptor"))
            .context("decompressing XCB1 batch payload"),
    )
    .context("joining XCB1 decode task");
    assert!(format!("{bad_frame:#}").contains("decompressing XCB1 batch payload"));
    assert_eq!(
        AppTreeMiss::classify(&bad_frame, AppTreeMiss::BlobMissing),
        AppTreeMiss::InvalidBlob
    );
    let disk_full = anyhow::Error::from(std::io::Error::from(std::io::ErrorKind::StorageFull))
        .context("writing blob");
    assert_eq!(
        AppTreeMiss::classify(&disk_full, AppTreeMiss::InvalidBlob),
        AppTreeMiss::LocalIo
    );
}

#[test]
fn a_failed_publish_puts_the_previous_bundle_back() {
    let td = TempDir::new().unwrap();
    let old = td.path().join("Demo.app");
    fs::create_dir_all(&old).unwrap();
    fs::write(old.join("Info.plist"), b"old").unwrap();
    // The staged bundle is gone, so the second rename fails after the old one moved aside.
    let err = replace_with(&td.path().join("missing-stage"), &old, td.path()).unwrap_err();
    assert!(format!("{err:#}").contains("publishing"), "{err:#}");
    assert_eq!(fs::read(old.join("Info.plist")).unwrap(), b"old");
    assert!(leftovers(td.path()).is_empty());
}

#[tokio::test]
async fn a_cache_entry_that_is_not_a_regular_file_is_quarantined_as_a_mismatch() {
    let td = TempDir::new().unwrap();
    let mut srv = server(td.path()).await;
    let src = write_app(&td.path().join("src"));
    client(&srv, "tok-rw")
        .push_app_tree(&src, "b1", &td.path().join("scratch"))
        .await
        .unwrap();
    let reader = client(&srv, "tok-ro");
    let cas = td.path().join("cas");
    let sha = sha_of(&scan_app_tree(&src).unwrap(), "Info.plist");
    // A sealed directory published under a file key.
    let stage = td.path().join("dir-stage");
    fs::create_dir_all(&stage).unwrap();
    fs::write(stage.join("x"), b"x").unwrap();
    let entry = local_blob_path(&cas, APP_FILE_BUCKET, &sha);
    fs::create_dir_all(entry.parent().unwrap()).unwrap();
    cas_entry::publish_dir(&stage, &entry, &[], cas_entry::PublishMeta::default()).unwrap();
    assert_eq!(cas_entry::check(&entry), cas_entry::EntryState::Valid);

    let err = reader
        .pull_app_tree("b1", &cas, &td.path().join("out"), LIMITS)
        .await
        .unwrap_err();
    assert_eq!(err.miss, AppTreeMiss::HashMismatch, "{err}");
    assert_ne!(cas_entry::check(&entry), cas_entry::EntryState::Valid);
    reader
        .pull_app_tree("b1", &cas, &td.path().join("out"), LIMITS)
        .await
        .unwrap();
    srv.shutdown().await;
}

/// A proxy in front of the control plane answers `fetch-batch` with `200 OK` and an HTML page.
#[tokio::test]
async fn a_200_response_that_is_not_an_xcb1_frame_is_invalid_blob_not_blob_missing() {
    use axum::routing::{get, post};
    let td = TempDir::new().unwrap();
    let src = write_app(&td.path().join("src"));
    let manifest_json = td.path().join("manifest.json");
    fs::write(
        &manifest_json,
        serde_json::to_vec(&scan_app_tree(&src).unwrap()).unwrap(),
    )
    .unwrap();
    let key = app_manifest_key("b1");
    let (wire, _) = pack_direct_cas_entry(APP_MANIFEST_BUCKET, &key, &manifest_json, 1).unwrap();
    let app = axum::Router::new()
        .route(
            &format!("/v1/direct-cas/blob/{APP_MANIFEST_BUCKET}/{key}"),
            get(move || async move { wire }),
        )
        .route(
            "/v1/direct-cas/blobs/fetch-batch",
            post(|| async { "<html><body>Sign in to continue</body></html>" }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let mut cfg = DirectRemoteCasConfig::new(url);
    cfg.bearer_token = Some("tok".into());
    let out = td.path().join("out");
    let err = DirectRemoteCasClient::new(cfg)
        .unwrap()
        .pull_app_tree("b1", &td.path().join("cas"), &out, LIMITS)
        .await
        .unwrap_err();
    assert_eq!(err.miss, AppTreeMiss::InvalidBlob, "{err}");
    assert!(!out.join("Demo.app").exists());
    srv.abort();
}

#[tokio::test]
async fn a_file_that_changed_after_the_scan_is_not_uploaded_under_its_old_key() {
    let td = TempDir::new().unwrap();
    let mut srv = server(td.path()).await;
    let worker = client(&srv, "tok-rw");
    let file = td.path().join("Demo");
    fs::write(&file, b"scanned bytes").unwrap();
    let scanned = sha256_file(&file).unwrap();
    fs::write(&file, b"bytes written after the scan").unwrap();

    let err = worker
        .push_file_blobs(vec![(scanned.clone(), file.clone())])
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("changed after it was scanned"),
        "{err:#}"
    );
    let r = DirectCasRef {
        bucket: APP_FILE_BUCKET.into(),
        key: scanned,
    };
    assert_eq!(
        worker
            .check_missing(std::slice::from_ref(&r))
            .await
            .unwrap(),
        vec![r]
    );
    srv.shutdown().await;
}
