//! `--download-app` against a loopback control plane that serves the real Direct-CAS routes
//! (`xcloom_cas::http_server`) next to a counting `.app.zip` artifact route.

use super::*;
use axum::http::{HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use xcloom_cas::app_tree::{local_blob_path, scan_app_tree, APP_FILE_BUCKET};
use xcloom_cas::http_server::{build_direct_cas_router, CasAuthToken, DirectCasHttpServerConfig};

struct Plane {
    url: String,
    zip_gets: Arc<AtomicUsize>,
    _srv: tokio::task::JoinHandle<()>,
}

fn write_app(stage: &Path) -> PathBuf {
    let app = stage.join("DemoApp.app");
    fs::create_dir_all(app.join("Frameworks")).unwrap();
    fs::write(app.join("Info.plist"), b"<plist/>").unwrap();
    fs::write(app.join("DemoApp"), b"\xcf\xfa\xed\xfe demo").unwrap();
    fs::write(app.join("Frameworks/Lib"), vec![3u8; 40_000]).unwrap();
    app
}

async fn plane(root: &Path, app_stage: &Path) -> Plane {
    let mut cfg =
        DirectCasHttpServerConfig::new(root.join("cas-store"), "127.0.0.1:0".parse().unwrap());
    cfg.tokens = vec![
        CasAuthToken::pinned("tok-worker", "team", false),
        CasAuthToken::pinned("tok-cli", "team", true),
    ];
    let (cas_router, _) = build_direct_cas_router(cfg).unwrap();
    let zip_path = root.join("DemoApp.app.zip");
    xcloom_pack::zip_parallel::pack_directory_to_ipa_zip(app_stage, &["DemoApp.app"], &zip_path)
        .unwrap();
    let zip = fs::read(&zip_path).unwrap();
    let zip_gets = Arc::new(AtomicUsize::new(0));
    let counter = zip_gets.clone();
    let app = cas_router.route(
        "/v1/builds/{id}/artifact",
        get(move || {
            let zip = zip.clone();
            let counter = counter.clone();
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                let mut resp = (StatusCode::OK, zip).into_response();
                resp.headers_mut().insert(
                    "x-xcloom-artifact-kind",
                    HeaderValue::from_static("app_bundle"),
                );
                resp
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Plane {
        url,
        zip_gets,
        _srv: srv,
    }
}

fn worker(p: &Plane) -> DirectRemoteCasClient {
    let mut cfg = DirectRemoteCasConfig::new(p.url.clone());
    cfg.bearer_token = Some("tok-worker".into());
    DirectRemoteCasClient::new(cfg).unwrap()
}

#[tokio::test]
async fn file_manifest_transfer_rebuilds_the_app_without_the_zip_and_reuses_the_cache() {
    let td = tempfile::tempdir().unwrap();
    let src = write_app(&td.path().join("stage"));
    let p = plane(td.path(), &td.path().join("stage")).await;
    worker(&p)
        .push_app_tree(&src, "b1", td.path())
        .await
        .unwrap();
    let http = NoRedirectClient::loopback();
    let cas = td.path().join("cas");

    let (app, audit) = download_unsigned_app_with_cache(
        &http,
        &p.url,
        "tok-cli",
        "b1",
        &td.path().join("o1"),
        &cas,
    )
    .await
    .unwrap();
    assert_eq!(app, td.path().join("o1/DemoApp.app"));
    assert_eq!(scan_app_tree(&app).unwrap(), scan_app_tree(&src).unwrap());
    assert_eq!(audit["transfer"], "file_manifest");
    assert_eq!(audit["fetched_blobs"], 3);
    assert!(audit.get("fallback_reason").is_none());

    // Second download of the same build: every file comes from the local cache.
    let (_, warm) = download_unsigned_app_with_cache(
        &http,
        &p.url,
        "tok-cli",
        "b1",
        &td.path().join("o2"),
        &cas,
    )
    .await
    .unwrap();
    assert_eq!(warm["transfer"], "file_manifest");
    assert_eq!(
        (
            warm["local_hits"].as_u64(),
            warm["fetched_raw_bytes"].as_u64()
        ),
        (Some(3), Some(0))
    );
    assert_eq!(
        p.zip_gets.load(Ordering::SeqCst),
        0,
        "the .app.zip is never fetched"
    );
}

#[tokio::test]
async fn each_miss_falls_back_to_the_zip_and_records_its_reason() {
    let td = tempfile::tempdir().unwrap();
    let src = write_app(&td.path().join("stage"));
    let p = plane(td.path(), &td.path().join("stage")).await;
    let w = worker(&p);
    // `b_bad`: Info.plist's key holds other bytes on the server.
    let plist_sha = xcloom_cas::app_tree::scan_app_tree(&src)
        .unwrap()
        .entries
        .iter()
        .find_map(|e| match e {
            xcloom_cas::app_tree::AppTreeEntry::File { path, sha256, .. }
                if path == "Info.plist" =>
            {
                Some(sha256.clone())
            }
            _ => None,
        })
        .unwrap();
    let evil = td.path().join("evil");
    fs::write(&evil, b"<plist>evil</plist>").unwrap();
    w.push_blob(APP_FILE_BUCKET, &plist_sha, &evil)
        .await
        .unwrap();
    w.push_app_tree(&src, "b_bad", td.path()).await.unwrap();

    let http = NoRedirectClient::loopback();
    let cas = td.path().join("cas");
    for (i, (token, build, reason)) in [
        ("tok-cli", "b_none", "manifest_missing"),
        ("tok-wrong", "b_bad", "auth_denied"),
        ("tok-cli", "b_bad", "hash_mismatch"),
    ]
    .into_iter()
    .enumerate()
    {
        let out = td.path().join(format!("out{i}"));
        let (app, audit) =
            download_unsigned_app_with_cache(&http, &p.url, token, build, &out, &cas)
                .await
                .unwrap();
        assert_eq!(audit["transfer"], "zip", "{reason}");
        assert_eq!(audit["fallback_reason"], reason);
        assert_eq!(app, out.join("DemoApp.app"));
        assert!(app.join("Info.plist").is_file());
        assert_eq!(fs::read(app.join("Info.plist")).unwrap(), b"<plist/>");
        assert_eq!(p.zip_gets.load(Ordering::SeqCst), i + 1);
    }
    // The poisoned blob did not stay in the local cache.
    assert_ne!(
        xcloom_core::cas_entry::check(&local_blob_path(&cas, APP_FILE_BUCKET, &plist_sha)),
        xcloom_core::cas_entry::EntryState::Valid
    );
}
