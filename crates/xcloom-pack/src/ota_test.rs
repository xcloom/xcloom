use super::*;
use axum::body::to_bytes;
use axum::http::Request;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use proptest::prelude::*;
use std::io::Write;
use tower::ServiceExt;
use xcloom_core::plist_ext::PlistFormat;

fn make_rgba_png(w: u32, h: u32, color: [u8; 4]) -> Vec<u8> {
    let mut raw_scanlines = Vec::with_capacity((h as usize) * (1 + (w as usize) * 4));
    let row_pixels = color.repeat(w as usize);
    for _ in 0..h {
        raw_scanlines.push(0u8); // filter type None
        raw_scanlines.extend_from_slice(&row_pixels);
    }
    let mut z = ZlibEncoder::new(Vec::new(), Compression::fast());
    z.write_all(&raw_scanlines).unwrap();
    let idat_body = z.finish().unwrap();

    let write_chunk = |out: &mut Vec<u8>, ctype: &[u8; 4], data: &[u8]| {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        let start = out.len();
        out.extend_from_slice(ctype);
        out.extend_from_slice(data);
        let crc = crc32fast::hash(&out[start..]);
        out.extend_from_slice(&crc.to_be_bytes());
    };

    let mut png = Vec::new();
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // 8-bit RGBA
    write_chunk(&mut png, b"IHDR", &ihdr);
    write_chunk(&mut png, b"IDAT", &idat_body);
    write_chunk(&mut png, b"IEND", &[]);
    png
}

fn synth_test_macho_arm64() -> Vec<u8> {
    let mut bin = vec![0u8; 0x8000];
    bin[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    bin[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
    bin[12..16].copy_from_slice(&2u32.to_le_bytes());
    bin[16..20].copy_from_slice(&2u32.to_le_bytes());
    bin[20..24].copy_from_slice(&(152u32 + 72).to_le_bytes());
    bin[24..28].copy_from_slice(&0x0020_0085u32.to_le_bytes());

    let c0 = 32usize;
    bin[c0..c0 + 4].copy_from_slice(&0x19u32.to_le_bytes());
    bin[c0 + 4..c0 + 8].copy_from_slice(&152u32.to_le_bytes());
    bin[c0 + 8..c0 + 14].copy_from_slice(b"__TEXT");
    bin[c0 + 24..c0 + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    bin[c0 + 32..c0 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c0 + 48..c0 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c0 + 56..c0 + 60].copy_from_slice(&5u32.to_le_bytes());
    bin[c0 + 60..c0 + 64].copy_from_slice(&5u32.to_le_bytes());
    bin[c0 + 64..c0 + 68].copy_from_slice(&1u32.to_le_bytes());

    let s0 = c0 + 72;
    bin[s0..s0 + 6].copy_from_slice(b"__text");
    bin[s0 + 16..s0 + 22].copy_from_slice(b"__TEXT");
    bin[s0 + 32..s0 + 40].copy_from_slice(&0x1_0000_1000u64.to_le_bytes());
    bin[s0 + 40..s0 + 48].copy_from_slice(&4u64.to_le_bytes());
    bin[s0 + 48..s0 + 52].copy_from_slice(&0x1000u32.to_le_bytes());
    bin[s0 + 52..s0 + 56].copy_from_slice(&2u32.to_le_bytes());
    bin[s0 + 64..s0 + 68].copy_from_slice(&0x8000_0400u32.to_le_bytes());
    bin[0x1000..0x1004].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());

    let c1 = 184usize;
    bin[c1..c1 + 4].copy_from_slice(&0x19u32.to_le_bytes());
    bin[c1 + 4..c1 + 8].copy_from_slice(&72u32.to_le_bytes());
    bin[c1 + 8..c1 + 18].copy_from_slice(b"__LINKEDIT");
    bin[c1 + 24..c1 + 32].copy_from_slice(&0x1_0000_4000u64.to_le_bytes());
    bin[c1 + 32..c1 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c1 + 40..c1 + 48].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c1 + 48..c1 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c1 + 56..c1 + 60].copy_from_slice(&1u32.to_le_bytes());
    bin[c1 + 60..c1 + 64].copy_from_slice(&1u32.to_le_bytes());
    bin
}

fn build_fixture_ios_app_with_extensions_and_watch(
    dir: &Path,
    root_id: &str,
    display_name: &str,
    schemes: &[&str],
    ext_ids: &[(&str, &str)],
    watch_app_id: &str,
    watch_ext_id: &str,
) -> PathBuf {
    static MACHO: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    let macho = MACHO.get_or_init(synth_test_macho_arm64);
    build_fixture_ios_app_with_extensions_and_watch_bin(
        dir,
        root_id,
        display_name,
        schemes,
        ext_ids,
        (watch_app_id, watch_ext_id),
        macho,
    )
}

fn build_fixture_ios_app_with_extensions_and_watch_bin(
    dir: &Path,
    root_id: &str,
    display_name: &str,
    schemes: &[&str],
    ext_ids: &[(&str, &str)],
    (watch_app_id, watch_ext_id): (&str, &str),
    macho: &[u8],
) -> PathBuf {
    static ICON_PNG: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    let icon_png = ICON_PNG.get_or_init(|| make_rgba_png(4, 4, [30, 120, 220, 255]));

    let app = dir.join("Sample.app");
    fs::create_dir_all(&app).unwrap();
    fs::write(app.join("Sample"), macho).unwrap();
    fs::write(app.join("AppIcon60x60@2x.png"), icon_png).unwrap();

    let mut url_type = Dictionary::new();
    url_type.insert(
        "CFBundleURLSchemes".into(),
        Value::Array(
            schemes
                .iter()
                .map(|s| Value::String((*s).to_string()))
                .collect(),
        ),
    );
    let mut root_plist = Dictionary::new();
    root_plist.insert("CFBundleExecutable".into(), Value::String("Sample".into()));
    root_plist.insert(
        "CFBundleIdentifier".into(),
        Value::String(root_id.to_string()),
    );
    root_plist.insert(
        "CFBundleDisplayName".into(),
        Value::String(display_name.to_string()),
    );
    root_plist.insert(
        "CFBundleName".into(),
        Value::String(display_name.to_string()),
    );
    root_plist.insert(
        "CFBundleURLTypes".into(),
        Value::Array(vec![Value::Dictionary(url_type)]),
    );
    write_plist_with_format(&app.join("Info.plist"), &root_plist, PlistFormat::Xml).unwrap();

    for &(container, ext_id) in ext_ids {
        let leaf = ext_id.rsplit('.').next().unwrap_or("ext");
        let ext_dir = app.join(container).join(format!("{leaf}.appex"));
        fs::create_dir_all(&ext_dir).unwrap();
        fs::write(ext_dir.join(leaf), macho).unwrap();
        let mut ext_plist = Dictionary::new();
        ext_plist.insert("CFBundleExecutable".into(), Value::String(leaf.to_string()));
        ext_plist.insert(
            "CFBundleIdentifier".into(),
            Value::String(ext_id.to_string()),
        );
        write_plist_with_format(&ext_dir.join("Info.plist"), &ext_plist, PlistFormat::Binary)
            .unwrap();
    }

    // Watch app + nested WatchKit extension
    let watch_app = app.join("Watch").join("CompanionWatch.app");
    let watch_ext = watch_app.join("PlugIns").join("CompanionWatchExt.appex");
    fs::create_dir_all(&watch_ext).unwrap();
    fs::write(watch_app.join("CompanionWatch"), macho).unwrap();
    fs::write(watch_ext.join("CompanionWatchExt"), macho).unwrap();

    let mut watch_plist = Dictionary::new();
    watch_plist.insert(
        "CFBundleExecutable".into(),
        Value::String("CompanionWatch".into()),
    );
    watch_plist.insert(
        "CFBundleIdentifier".into(),
        Value::String(watch_app_id.to_string()),
    );
    watch_plist.insert(
        "WKCompanionAppBundleIdentifier".into(),
        Value::String(root_id.to_string()),
    );
    write_plist_with_format(
        &watch_app.join("Info.plist"),
        &watch_plist,
        PlistFormat::Xml,
    )
    .unwrap();

    let mut ns_attrs = Dictionary::new();
    ns_attrs.insert(
        "WKAppBundleIdentifier".into(),
        Value::String(watch_app_id.to_string()),
    );
    let mut ns_ext = Dictionary::new();
    ns_ext.insert("NSExtensionAttributes".into(), Value::Dictionary(ns_attrs));

    let mut watch_ext_plist = Dictionary::new();
    watch_ext_plist.insert(
        "CFBundleExecutable".into(),
        Value::String("CompanionWatchExt".into()),
    );
    watch_ext_plist.insert(
        "CFBundleIdentifier".into(),
        Value::String(watch_ext_id.to_string()),
    );
    watch_ext_plist.insert(
        "WKAppBundleIdentifier".into(),
        Value::String(watch_app_id.to_string()),
    );
    watch_ext_plist.insert("NSExtension".into(), Value::Dictionary(ns_ext));
    write_plist_with_format(
        &watch_ext.join("Info.plist"),
        &watch_ext_plist,
        PlistFormat::Xml,
    )
    .unwrap();

    app
}

fn snapshot_dir_bytes(root: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, cur: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        let mut entries: Vec<PathBuf> = fs::read_dir(cur)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        entries.sort();
        for p in entries {
            let sm = fs::symlink_metadata(&p).unwrap();
            let rel = p
                .strip_prefix(root)
                .unwrap()
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            if sm.is_dir() {
                walk(root, &p, out);
            } else if sm.is_file() {
                out.insert(rel, fs::read(&p).unwrap());
            }
        }
    }
    let mut map = BTreeMap::new();
    walk(root, root, &mut map);
    map
}

#[cfg(feature = "oracle-tests")]
#[test]
fn side_by_side_rewrites_nested_watch_and_extensions_and_resigns_idempotently() {
    let tmp = tempfile::tempdir().unwrap();
    let src_app = build_fixture_ios_app_with_extensions_and_watch(
        &tmp.path().join("src"),
        "com.example.studio",
        "Studio",
        &["studio", "studio-x"],
        &[
            ("PlugIns", "com.example.studio.share"),
            ("Extensions", "com.example.studio.liveactivity"),
        ],
        "com.example.studio.watchkitapp",
        "com.example.studio.watchkitapp.watchkitextension",
    );

    let dst1 = tmp.path().join("out1").join("Sample.app");
    let dst2 = tmp.path().join("out2").join("Sample.app");
    let opts = SideBySideOptions {
        team_id: "TEAM556677".to_string(),
        ..SideBySideOptions::default()
    };

    let rep1 =
        prepare_side_by_side_app(&src_app, &dst1, &opts, Some(&SigningMaterial::AdHoc)).unwrap();
    assert_eq!(rep1.bundle_id, "com.example.studio.dev");
    assert_eq!(rep1.display_name, "Studio Dev");
    assert_eq!(rep1.url_schemes, vec!["dev-studio", "dev-studio-x"]);
    assert_eq!(rep1.badged_icons, 1);
    assert_eq!(rep1.signed_items, 5);
    for ext_id in rep1.nested_bundle_ids.values() {
        assert!(
            ext_id.starts_with("com.example.studio.dev."),
            "violated installd prefix invariant: {ext_id}"
        );
    }

    // Verify Watch companion & extension bundle pointers were rewritten
    let (w_plist, _) =
        read_plist_preserving_format(&dst1.join("Watch/CompanionWatch.app/Info.plist")).unwrap();
    assert_eq!(
        w_plist
            .get("WKCompanionAppBundleIdentifier")
            .and_then(Value::as_string),
        Some("com.example.studio.dev")
    );
    let (we_plist, _) = read_plist_preserving_format(
        &dst1.join("Watch/CompanionWatch.app/PlugIns/CompanionWatchExt.appex/Info.plist"),
    )
    .unwrap();
    assert_eq!(
        we_plist
            .get("WKAppBundleIdentifier")
            .and_then(Value::as_string),
        Some("com.example.studio.dev.watchkitapp")
    );
    assert_eq!(
        we_plist
            .get("NSExtension")
            .and_then(Value::as_dictionary)
            .and_then(|d| d.get("NSExtensionAttributes"))
            .and_then(Value::as_dictionary)
            .and_then(|d| d.get("WKAppBundleIdentifier"))
            .and_then(Value::as_string),
        Some("com.example.studio.dev.watchkitapp")
    );

    // Second pass on already-prepared `.app` MUST be 100% idempotent (`f(f(x)) == f(x)`)
    let rep2 =
        prepare_side_by_side_app(&dst1, &dst2, &opts, Some(&SigningMaterial::AdHoc)).unwrap();
    assert_eq!(rep2, rep1);
    assert_eq!(snapshot_dir_bytes(&dst2), snapshot_dir_bytes(&dst1));
}

#[test]
fn manifest_plist_and_html_escape_xss_and_reject_injection() {
    assert!(generate_ota_manifest_plist("", "com.a.b", "1.0", "App").is_err());
    assert!(generate_ota_manifest_plist("javascript:alert(1)", "com.a.b", "1.0", "App").is_err());
    assert!(generate_ota_manifest_plist(
        "https://edge.example.com/a.ipa\nbad",
        "com.a.b",
        "1.0",
        "App"
    )
    .is_err());
    assert!(generate_ota_manifest_plist(
        "https://user:pass@edge.example.com/a.ipa",
        "com.a.b",
        "1.0",
        "App"
    )
    .is_err());

    let xml = generate_ota_manifest_plist(
        "https://ota.example.com/ipa/tok/app.ipa",
        "com.example.app.dev",
        "2.1.0",
        "Studio <Dev> & QA",
    )
    .unwrap();
    let parsed = Value::from_reader_xml(std::io::Cursor::new(&xml))
        .unwrap()
        .into_dictionary()
        .unwrap();
    let item0 = parsed
        .get("items")
        .and_then(Value::as_array)
        .unwrap()
        .first()
        .unwrap()
        .as_dictionary()
        .unwrap();
    let meta = item0.get("metadata").unwrap().as_dictionary().unwrap();
    assert_eq!(
        meta.get("bundle-identifier").and_then(Value::as_string),
        Some("com.example.app.dev")
    );
    assert_eq!(
        meta.get("kind").and_then(Value::as_string),
        Some("software")
    );
    assert_eq!(
        meta.get("title").and_then(Value::as_string),
        Some("Studio <Dev> & QA")
    );

    let html = render_ota_install_page_html(&OtaInstallPage {
        title: "<script>alert(1)</script>".into(),
        bundle_id: "com.example.app\"onload=\"evil()".into(),
        version: "1.0<img src=x>".into(),
        manifest_https_url: "https://ota.example.com/manifest/tok123/manifest.plist".into(),
        ..Default::default()
    });
    assert!(!html.contains("<script>alert(1)</script>"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(html.contains("&quot;onload=&quot;evil()"));
    assert!(html.contains(
        "itms-services://?action=download-manifest&amp;url=https%3A%2F%2Fota.example.com%2Fmanifest%2Ftok123%2Fmanifest.plist"
    ));
}

#[tokio::test]
async fn ota_router_serves_html_manifest_head_206_ranges_416_and_constant_time_404() {
    let tmp = tempfile::tempdir().unwrap();
    let ipa_path = tmp.path().join("app.ipa");
    let ipa_payload: Vec<u8> = (0..4096u32).map(|i| ((i * 37 + 13) & 0xff) as u8).collect();
    fs::write(&ipa_path, &ipa_payload).unwrap();

    let state = Arc::new(OtaServeState::single(
        OtaArtifact {
            token: "secret-ota-token-99".to_string(),
            ipa_path,
            bundle_id: "com.example.app.dev".to_string(),
            version: "1.4.2".to_string(),
            title: "Example Dev".to_string(),
            ..Default::default()
        },
        None,
    ));
    let app = ota_router(state);

    // 1. Invalid token -> 404
    let r_404 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/install/wrong-token")
                .header("Host", "edge.trycloudflare.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_404.status(), StatusCode::NOT_FOUND);

    // 2. Install HTML page derives `https://<Host>/manifest/:token/manifest.plist`
    let r_html = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/install/secret-ota-token-99")
                .header("Host", "edge.trycloudflare.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_html.status(), StatusCode::OK);
    let html_str = String::from_utf8(
        to_bytes(r_html.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(html_str.contains(
        "https%3A%2F%2Fedge.trycloudflare.com%2Fmanifest%2Fsecret-ota-token-99%2Fmanifest.plist"
    ));
    // The served page shows the real IPA size and pins its only script with the CSP hash.
    assert!(
        html_str.contains("<dt>Size</dt><dd>&lt; 0.1 MB</dd>"),
        "{html_str}"
    );

    // 3. Manifest XML plist
    let r_plist = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/manifest/secret-ota-token-99/manifest.plist")
                .header("Host", "edge.trycloudflare.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_plist.status(), StatusCode::OK);
    assert_eq!(
        r_plist.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/xml"
    );
    let plist_bytes = to_bytes(r_plist.into_body(), 1024 * 1024).await.unwrap();
    assert!(std::str::from_utf8(&plist_bytes)
        .unwrap()
        .contains("https://edge.trycloudflare.com/ipa/secret-ota-token-99/app.ipa"));

    // 4. HEAD request returns Content-Length + Accept-Ranges with empty body
    let r_head = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::HEAD)
                .uri("/ipa/secret-ota-token-99/app.ipa")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_head.status(), StatusCode::OK);
    assert_eq!(
        r_head.headers().get(header::ACCEPT_RANGES).unwrap(),
        "bytes"
    );
    assert_eq!(
        r_head.headers().get(header::CONTENT_LENGTH).unwrap(),
        "4096"
    );
    assert!(to_bytes(r_head.into_body(), 1024).await.unwrap().is_empty());

    // 5. Suffix range `bytes=-100`, open range `bytes=4000-`, clamped range `bytes=4090-99999`
    for (hdr, exp_slice, exp_cr) in [
        (
            "bytes=-100",
            &ipa_payload[3996..4096],
            "bytes 3996-4095/4096",
        ),
        (
            "bytes=4000-",
            &ipa_payload[4000..4096],
            "bytes 4000-4095/4096",
        ),
        (
            "bytes=4090-99999",
            &ipa_payload[4090..4096],
            "bytes 4090-4095/4096",
        ),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/ipa/secret-ota-token-99/app.ipa")
                    .header(header::RANGE, hdr)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(resp.headers().get(header::CONTENT_RANGE).unwrap(), exp_cr);
        let body = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        assert_eq!(body.as_ref(), exp_slice);
    }

    // 6. Out-of-bounds, inverted, overflow, and malformed ranges -> 416 with `Content-Range: bytes */4096`
    for bad_hdr in [
        "bytes=4096-4100",
        "bytes=500-200",
        "bytes=-0",
        "bytes=-",
        "bytes=0-99999999999999999999999999999",
        "items=0-10",
        "bytes=0-10,20-30",
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/ipa/secret-ota-token-99/app.ipa")
                    .header(header::RANGE, bad_hdr)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::RANGE_NOT_SATISFIABLE,
            "expected 416 for {bad_hdr}"
        );
        assert_eq!(
            resp.headers().get(header::CONTENT_RANGE).unwrap(),
            "bytes */4096"
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 12,
        max_shrink_iters: 32,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn prop_http_206_random_range_slicing_stitches_exact_ipa_and_adversarial_416_never_panics(
        ipa_bytes in prop::collection::vec(any::<u8>(), 1..3000),
        chunk_sizes in prop::collection::vec(1usize..512, 1..24),
        bad_start_delta in 0u64..1024,
        arb_header in "(bytes=)?[-0-9a-zA-Z, ]{0,40}",
    ) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let ipa_path = tmp.path().join("prop.ipa");
        fs::write(&ipa_path, &ipa_bytes).unwrap();

        let router = ota_router(Arc::new(OtaServeState::single(
            OtaArtifact {
                token: "prop-tok".to_string(),
                ipa_path,
                bundle_id: "com.prop.app".to_string(),
                version: "1.0".to_string(),
                title: "Prop".to_string(),
                ..Default::default()
            },
            Some("https://ota.example.com".to_string()),
        )));

        rt.block_on(async {
            // A. Stitch arbitrary contiguous Range slices across the entire `.ipa`
            let mut stitched = Vec::with_capacity(ipa_bytes.len());
            let mut offset = 0usize;
            let mut step_idx = 0usize;
            while offset < ipa_bytes.len() {
                let step = chunk_sizes[step_idx % chunk_sizes.len()];
                step_idx += 1;
                let req_end = offset + step - 1; // intentionally may exceed `len - 1` on final chunk!
                let range_hdr = format!("bytes={offset}-{req_end}");
                let resp = router
                    .clone()
                    .oneshot(
                        Request::builder()
                            .uri("/ipa/prop-tok/app.ipa")
                            .header(header::RANGE, range_hdr)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
                let chunk = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
                stitched.extend_from_slice(&chunk);
                offset += chunk.len();
            }
            assert_eq!(stitched, ipa_bytes);

            // B. Out-of-bounds & inverted Range headers always return 416 with `bytes */<len>`
            let total = ipa_bytes.len() as u64;
            let oob_start = total + bad_start_delta;
            let oob_hdr = format!("bytes={oob_start}-{}", oob_start + 10);
            let resp_oob = router
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/ipa/prop-tok/app.ipa")
                        .header(header::RANGE, oob_hdr)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp_oob.status(), StatusCode::RANGE_NOT_SATISFIABLE);

            if total >= 2 {
                let inv_hdr = format!("bytes={}-0", total - 1);
                let resp_inv = router
                    .clone()
                    .oneshot(
                        Request::builder()
                            .uri("/ipa/prop-tok/app.ipa")
                            .header(header::RANGE, inv_hdr)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(resp_inv.status(), StatusCode::RANGE_NOT_SATISFIABLE);
            }

            // C. Arbitrary fuzz Range string never panics or underflows (including on 0-byte file)
            let _ = parse_http_byte_range(&arb_header, 0);
            let _ = parse_http_byte_range(&arb_header, total);
        });
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 32,
        max_shrink_iters: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn prop_side_by_side_idempotency_and_installd_extension_prefix_invariant(
        org in "[a-z]{3,6}",
        app_slug in "[a-z]{3,7}",
        already_suffixed in any::<bool>(),
        scheme_already_prefixed in any::<bool>(),
        anomalous_ext_prefix in any::<bool>(),
    ) {
        let case_root = {
            use std::sync::atomic::{AtomicUsize, Ordering};
            static SEQ: AtomicUsize = AtomicUsize::new(0);
            std::env::temp_dir().join(format!(
                "xcloom-ota-sbs-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ))
        };
        struct DirGuard(PathBuf);
        impl Drop for DirGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _guard = DirGuard(case_root.clone());
        let base_id = format!("com.{org}.{app_slug}");
        let init_root_id = if already_suffixed {
            format!("{base_id}.dev")
        } else {
            base_id.clone()
        };
        let init_display = if already_suffixed {
            "Alpha Dev"
        } else {
            "Alpha"
        };
        let init_scheme = if scheme_already_prefixed {
            format!("dev-{app_slug}")
        } else {
            app_slug.clone()
        };
        let ext1_id = if anomalous_ext_prefix {
            "io.legacy.unprefixed.widget".to_string()
        } else {
            format!("{init_root_id}.widget")
        };
        let watch_id = format!("{base_id}.watchapp");
        let watch_ext_id = if anomalous_ext_prefix {
            "io.legacy.watchext".to_string()
        } else {
            format!("{watch_id}.watchext")
        };

        let src_app = build_fixture_ios_app_with_extensions_and_watch_bin(
            &case_root.join("in"),
            &init_root_id,
            init_display,
            &[&init_scheme],
            &[("PlugIns", &ext1_id)],
            (&watch_id, &watch_ext_id),
            b"stub-macho",
        );
        let pass1_app = case_root.join("p1/Sample.app");
        let pass2_app = case_root.join("p2/Sample.app");
        let opts = SideBySideOptions::default();

        let r1 = prepare_side_by_side_app(&src_app, &pass1_app, &opts, None).unwrap();
        let r2 = prepare_side_by_side_app(&pass1_app, &pass2_app, &opts, None).unwrap();

        let expected_root = format!("{base_id}.dev");
        prop_assert_eq!(&r1.bundle_id, &expected_root);
        prop_assert!(!r1.bundle_id.ends_with(".dev.dev"));
        prop_assert_eq!(&r1.display_name, "Alpha Dev");
        prop_assert!(!r1.display_name.ends_with(" Dev Dev"));
        prop_assert_eq!(&r1.url_schemes, &vec![format!("dev-{app_slug}")]);
        prop_assert!(!r1.url_schemes[0].starts_with("dev-dev-"));

        let req_prefix = format!("{expected_root}.");
        for (rel, nested_id) in &r1.nested_bundle_ids {
            prop_assert!(
                nested_id.starts_with(&req_prefix),
                "nested bundle {rel} id '{nested_id}' must start with '{req_prefix}'"
            );
            prop_assert!(!nested_id.contains(".dev.dev."));
        }

        prop_assert_eq!(r2, r1);
        prop_assert_eq!(snapshot_dir_bytes(&pass2_app), snapshot_dir_bytes(&pass1_app));
    }
}

#[cfg(feature = "oracle-tests")]
fn build_synth_mobileprovision(
    team_id: &str,
    app_id_pattern: &str,
    get_task_allow: bool,
    expired: bool,
) -> Vec<u8> {
    build_synth_mobileprovision_with_certs(team_id, app_id_pattern, get_task_allow, expired, &[])
}

#[cfg(feature = "oracle-tests")]
fn build_synth_mobileprovision_with_certs(
    team_id: &str,
    app_id_pattern: &str,
    get_task_allow: bool,
    expired: bool,
    certs: &[&[u8]],
) -> Vec<u8> {
    use chrono::{Duration as ChronoDuration, Utc};
    let exp = if expired {
        Utc::now() - ChronoDuration::days(10)
    } else {
        Utc::now() + ChronoDuration::days(180)
    };
    let mut ent = Dictionary::new();
    ent.insert(
        "application-identifier".into(),
        Value::String(app_id_pattern.to_string()),
    );
    ent.insert(
        "com.apple.developer.team-identifier".into(),
        Value::String(team_id.to_string()),
    );
    ent.insert("get-task-allow".into(), Value::Boolean(get_task_allow));
    ent.insert(
        "aps-environment".into(),
        Value::String("development".into()),
    );

    let mut root = Dictionary::new();
    root.insert("Name".into(), Value::String("XCLoom Dev Profile".into()));
    root.insert(
        "TeamIdentifier".into(),
        Value::Array(vec![Value::String(team_id.to_string())]),
    );
    root.insert("Entitlements".into(), Value::Dictionary(ent));
    root.insert(
        "ExpirationDate".into(),
        Value::Date(plist::Date::from(std::time::SystemTime::from(exp))),
    );
    if !certs.is_empty() {
        root.insert(
            "DeveloperCertificates".into(),
            Value::Array(certs.iter().map(|c| Value::Data(c.to_vec())).collect()),
        );
    }

    let mut xml = Vec::new();
    Value::Dictionary(root).to_writer_xml(&mut xml).unwrap();

    xcloom_test_support::cms_signed_data(&xml)
}

#[cfg(unix)]
#[test]
fn side_by_side_rejects_symlinked_info_plist_plugins_extensions_and_watch_without_write_through() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let victim_plist = tmp.path().join("victim_external_Info.plist");
    let victim_bytes = b"UNTOUCHED-EXTERNAL-PLIST-SENTINEL";
    fs::write(&victim_plist, victim_bytes).unwrap();

    // 1. Symlinked root Info.plist
    let base_app = build_fixture_ios_app_with_extensions_and_watch(
        &tmp.path().join("case1"),
        "com.acme.wallet",
        "Wallet",
        &["wallet"],
        &[("PlugIns", "com.acme.wallet.widget")],
        "com.acme.wallet.watch",
        "com.acme.wallet.watch.ext",
    );
    fs::remove_file(base_app.join("Info.plist")).unwrap();
    symlink(&victim_plist, base_app.join("Info.plist")).unwrap();
    let err = prepare_side_by_side_app(
        &base_app,
        &tmp.path().join("out1/Sample.app"),
        &SideBySideOptions::default(),
        None,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("symlink"),
        "expected symlink error for root Info.plist, got: {err:#}"
    );
    assert_eq!(fs::read(&victim_plist).unwrap(), victim_bytes);

    // 2. Symlinked PlugIns, Extensions, and Watch directories
    for container in ["PlugIns", "Extensions", "Watch"] {
        let app = build_fixture_ios_app_with_extensions_and_watch(
            &tmp.path().join(format!("case_{container}")),
            "com.acme.wallet",
            "Wallet",
            &["wallet"],
            &[("PlugIns", "com.acme.wallet.widget")],
            "com.acme.wallet.watch",
            "com.acme.wallet.watch.ext",
        );
        let target_dir = tmp.path().join(format!("ext_outside_{container}"));
        fs::create_dir_all(&target_dir).unwrap();
        let link_path = app.join(container);
        if link_path.exists() {
            fs::remove_dir_all(&link_path).unwrap();
        }
        symlink(&target_dir, &link_path).unwrap();

        let err = prepare_side_by_side_app(
            &app,
            &tmp.path().join(format!("out_{container}/Sample.app")),
            &SideBySideOptions::default(),
            None,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("symlink"),
            "expected symlink error for {container}, got: {err:#}"
        );
    }

    // 3. Symlinked nested .appex Info.plist inside PlugIns/
    let app_nested = build_fixture_ios_app_with_extensions_and_watch(
        &tmp.path().join("case_nested_plist"),
        "com.acme.wallet",
        "Wallet",
        &["wallet"],
        &[("PlugIns", "com.acme.wallet.widget")],
        "com.acme.wallet.watch",
        "com.acme.wallet.watch.ext",
    );
    let nested_plist = app_nested.join("PlugIns/widget.appex/Info.plist");
    fs::remove_file(&nested_plist).unwrap();
    symlink(&victim_plist, &nested_plist).unwrap();
    let err = prepare_side_by_side_app(
        &app_nested,
        &tmp.path().join("out_nested/Sample.app"),
        &SideBySideOptions::default(),
        None,
    )
    .unwrap_err();
    assert!(err.to_string().contains("symlink"), "got: {err:#}");
    assert_eq!(fs::read(&victim_plist).unwrap(), victim_bytes);
}

#[cfg(feature = "oracle-tests")]
#[test]
fn explicit_non_adhoc_signing_material_always_resigns_presigned_main_and_nested_bundles() {
    use xcloom_sign::der_cms::{build_self_signed_x509_cert_der, CodeSignPrivateKey};

    let tmp = tempfile::tempdir().unwrap();
    let src_app = build_fixture_ios_app_with_extensions_and_watch(
        &tmp.path().join("src"),
        "com.acme.pay",
        "Pay",
        &["pay"],
        &[("PlugIns", "com.acme.pay.widget")],
        "com.acme.pay.watch",
        "com.acme.pay.watch.ext",
    );

    let key_a = CodeSignPrivateKey::generate_p256();
    let cert_a =
        build_self_signed_x509_cert_der(&key_a, "Cert Alpha Original Distribution", "US").unwrap();
    let mat_a = SigningMaterial::from_der_and_key(vec![cert_a], key_a).unwrap();

    let key_b = CodeSignPrivateKey::generate_p256();
    let cert_b =
        build_self_signed_x509_cert_der(&key_b, "Cert Bravo Developer Override", "US").unwrap();
    let mat_b = SigningMaterial::from_der_and_key(vec![cert_b], key_b).unwrap();

    // Pre-sign with Cert A under the exact same team_id
    sign_app_tree_pure(&src_app, "TEAM998877", &BTreeMap::new(), &mat_a).unwrap();
    let main_before = fs::read(src_app.join("Sample")).unwrap();
    assert!(main_before
        .windows(b"Cert Alpha Original Distribution".len())
        .any(|w| w == b"Cert Alpha Original Distribution"));

    // Pass no-op SideBySideOptions (no suffix, no badge -> any_mutated == false) with Cert B
    let noop_opts = SideBySideOptions {
        bundle_id_suffix: String::new(),
        display_suffix: String::new(),
        url_scheme_prefix: String::new(),
        badge_icons: false,
        badge_label: "DEV".into(),
        team_id: "TEAM998877".into(),
        profile_path: None,
        ..SideBySideOptions::default()
    };
    let dst_app = tmp.path().join("dst/Sample.app");
    let rep = prepare_side_by_side_app(&src_app, &dst_app, &noop_opts, Some(&mat_b)).unwrap();
    assert!(rep.signed_items >= 4);

    // Verify main app AND nested PlugIns/.appex + Watch/.app + Watch/PlugIns/.appex carry Cert B
    for rel_bin in [
        "Sample",
        "PlugIns/widget.appex/widget",
        "Watch/CompanionWatch.app/CompanionWatch",
        "Watch/CompanionWatch.app/PlugIns/CompanionWatchExt.appex/CompanionWatchExt",
    ] {
        let bytes = fs::read(dst_app.join(rel_bin)).unwrap();
        assert!(
            bytes
                .windows(b"Cert Bravo Developer Override".len())
                .any(|w| w == b"Cert Bravo Developer Override"),
            "{rel_bin} was not re-signed with explicit Cert B"
        );
        assert!(
            !bytes
                .windows(b"Cert Alpha Original Distribution".len())
                .any(|w| w == b"Cert Alpha Original Distribution"),
            "{rel_bin} retained old Cert A signature"
        );
    }
    for rel_bundle in [
        "",
        "PlugIns/widget.appex",
        "Watch/CompanionWatch.app",
        "Watch/CompanionWatch.app/PlugIns/CompanionWatchExt.appex",
    ] {
        let bpath = if rel_bundle.is_empty() {
            dst_app.clone()
        } else {
            dst_app.join(rel_bundle)
        };
        let v = verify_signature_pure(&bpath).unwrap();
        assert!(v.valid && !v.adhoc && v.has_cms);
    }
}

#[cfg(feature = "oracle-tests")]
#[test]
fn side_by_side_embeds_and_validates_profile_syncs_entitlements_and_strips_stale_profiles() {
    use xcloom_sign::der_cms::{build_self_signed_x509_cert_der, CodeSignPrivateKey};

    let tmp = tempfile::tempdir().unwrap();
    let src_app = build_fixture_ios_app_with_extensions_and_watch(
        &tmp.path().join("src"),
        "com.acme.nova",
        "Nova",
        &["nova"],
        &[("PlugIns", "com.acme.nova.widget")],
        "com.acme.nova.watch",
        "com.acme.nova.watch.ext",
    );

    // Seed stale App Store embedded.mobileprovision files + beta-reports-active entitlements
    let stale_root_prof =
        build_synth_mobileprovision("TEAM112233", "TEAM112233.com.acme.nova", false, false);
    let stale_ext_prof = build_synth_mobileprovision(
        "TEAM112233",
        "TEAM112233.com.acme.nova.widget",
        false,
        false,
    );
    fs::write(src_app.join("embedded.mobileprovision"), &stale_root_prof).unwrap();
    fs::write(
        src_app.join("PlugIns/widget.appex/embedded.mobileprovision"),
        &stale_ext_prof,
    )
    .unwrap();

    let mut dist_ent = Dictionary::new();
    dist_ent.insert(
        "application-identifier".into(),
        Value::String("TEAM112233.com.acme.nova".into()),
    );
    dist_ent.insert(
        "com.apple.developer.team-identifier".into(),
        Value::String("TEAM112233".into()),
    );
    dist_ent.insert("get-task-allow".into(), Value::Boolean(false));
    dist_ent.insert("beta-reports-active".into(), Value::Boolean(true));
    let mut init_ents = BTreeMap::new();
    init_ents.insert(src_app.clone(), dist_ent);
    sign_app_tree_pure(&src_app, "TEAM112233", &init_ents, &SigningMaterial::AdHoc).unwrap();

    // 1. Expired profile rejected
    let expired_prof_path = tmp.path().join("expired.mobileprovision");
    fs::write(
        &expired_prof_path,
        build_synth_mobileprovision("TEAM112233", "TEAM112233.*", true, true),
    )
    .unwrap();
    let err_exp = prepare_side_by_side_app(
        &src_app,
        &tmp.path().join("out_exp/Sample.app"),
        &SideBySideOptions {
            profile_path: Some(expired_prof_path),
            ..SideBySideOptions::default()
        },
        None,
    )
    .unwrap_err();
    assert!(err_exp.to_string().contains("expired"), "got: {err_exp:#}");

    // 2. Mismatched bundle-id profile rejected
    let wrong_prof_path = tmp.path().join("wrong.mobileprovision");
    fs::write(
        &wrong_prof_path,
        build_synth_mobileprovision("TEAM112233", "TEAM112233.com.other.app.dev", true, false),
    )
    .unwrap();
    let err_wrong = prepare_side_by_side_app(
        &src_app,
        &tmp.path().join("out_wrong/Sample.app"),
        &SideBySideOptions {
            profile_path: Some(wrong_prof_path),
            ..SideBySideOptions::default()
        },
        None,
    )
    .unwrap_err();
    assert!(
        err_wrong.to_string().contains("does not match"),
        "got: {err_wrong:#}"
    );

    // 3. Explicit root-only .dev profile embeds root profile, removes stale widget profile, and syncs entitlements
    let key = CodeSignPrivateKey::generate_p256();
    let cert = build_self_signed_x509_cert_der(&key, "Apple Development: Dev", "US").unwrap();
    let dev_prof_bytes = build_synth_mobileprovision_with_certs(
        "TEAM445566",
        "TEAM445566.com.acme.nova.dev",
        true,
        false,
        &[&cert],
    );
    let dev_prof_path = tmp.path().join("dev_root.mobileprovision");
    fs::write(&dev_prof_path, &dev_prof_bytes).unwrap();
    let dev_mat = SigningMaterial::from_der_and_key(vec![cert.clone()], key).unwrap();

    let dst_dev = tmp.path().join("out_dev/Sample.app");
    let rep = prepare_side_by_side_app(
        &src_app,
        &dst_dev,
        &SideBySideOptions {
            profile_path: Some(dev_prof_path),
            ..SideBySideOptions::default()
        },
        Some(&dev_mat),
    )
    .unwrap();
    assert_eq!(rep.bundle_id, "com.acme.nova.dev");
    assert_eq!(
        fs::read(dst_dev.join("embedded.mobileprovision")).unwrap(),
        dev_prof_bytes
    );
    assert!(
        !dst_dev
            .join("PlugIns/widget.appex/embedded.mobileprovision")
            .exists(),
        "stale prod widget mobileprovision must be stripped when root profile is non-wildcard"
    );
    let synced_ent = read_archived_entitlements(&dst_dev);
    assert_eq!(
        synced_ent
            .get("application-identifier")
            .and_then(Value::as_string),
        Some("TEAM445566.com.acme.nova.dev")
    );
    assert_eq!(
        synced_ent
            .get("com.apple.developer.team-identifier")
            .and_then(Value::as_string),
        Some("TEAM445566")
    );
    assert_eq!(
        synced_ent.get("get-task-allow").and_then(Value::as_boolean),
        Some(true)
    );
    assert!(
        !synced_ent.contains_key("beta-reports-active"),
        "beta-reports-active must be stripped when absent from dev profile"
    );

    // 4. Wildcard profile embeds into BOTH root .app and nested .appex/.app bundles
    let wild_bytes =
        build_synth_mobileprovision_with_certs("TEAM445566", "TEAM445566.*", true, false, &[&cert]);
    let wild_path = tmp.path().join("wildcard.mobileprovision");
    fs::write(&wild_path, &wild_bytes).unwrap();
    let dst_wild = tmp.path().join("out_wild/Sample.app");
    prepare_side_by_side_app(
        &src_app,
        &dst_wild,
        &SideBySideOptions {
            profile_path: Some(wild_path),
            ..SideBySideOptions::default()
        },
        Some(&dev_mat),
    )
    .unwrap();
    assert_eq!(
        fs::read(dst_wild.join("embedded.mobileprovision")).unwrap(),
        wild_bytes
    );
    assert_eq!(
        fs::read(dst_wild.join("PlugIns/widget.appex/embedded.mobileprovision")).unwrap(),
        wild_bytes
    );
    assert_eq!(
        fs::read(dst_wild.join("Watch/CompanionWatch.app/embedded.mobileprovision")).unwrap(),
        wild_bytes
    );
}

// --- Side-by-side install correctness (URL schemes, entitlements, profiles, device gate) ---

fn test_signing_material() -> &'static SigningMaterial {
    use xcloom_sign::der_cms::{build_self_signed_x509_cert_der, CodeSignPrivateKey};
    static MAT: std::sync::OnceLock<SigningMaterial> = std::sync::OnceLock::new();
    MAT.get_or_init(|| {
        let key = CodeSignPrivateKey::generate_p256();
        let cert =
            build_self_signed_x509_cert_der(&key, "Apple Development: OTA Fixture", "US").unwrap();
        SigningMaterial::from_der_and_key(vec![cert], key).unwrap()
    })
}

/// Synthetic Development / Ad Hoc / App Store profile (CMS-wrapped XML plist).
fn build_device_profile(
    team_id: &str,
    app_id_pattern: &str,
    devices: &[&str],
    get_task_allow: bool,
    developer_certs: &[&[u8]],
    extra_entitlements: &[(&str, Value)],
) -> Vec<u8> {
    let mut ent = Dictionary::new();
    ent.insert(
        "application-identifier".into(),
        Value::String(app_id_pattern.to_string()),
    );
    ent.insert(
        "com.apple.developer.team-identifier".into(),
        Value::String(team_id.to_string()),
    );
    ent.insert("get-task-allow".into(), Value::Boolean(get_task_allow));
    for (k, v) in extra_entitlements {
        ent.insert((*k).into(), v.clone());
    }
    let mut root = Dictionary::new();
    root.insert(
        "Name".into(),
        Value::String(format!("Fixture {app_id_pattern}")),
    );
    root.insert(
        "TeamIdentifier".into(),
        Value::Array(vec![Value::String(team_id.to_string())]),
    );
    root.insert("Entitlements".into(), Value::Dictionary(ent));
    root.insert(
        "ExpirationDate".into(),
        Value::Date(plist::Date::from(
            std::time::SystemTime::now() + std::time::Duration::from_secs(180 * 86_400),
        )),
    );
    if !devices.is_empty() {
        root.insert(
            "ProvisionedDevices".into(),
            Value::Array(devices.iter().map(|d| Value::String((*d).into())).collect()),
        );
    }
    root.insert(
        "DeveloperCertificates".into(),
        Value::Array(
            developer_certs
                .iter()
                .map(|c| Value::Data(c.to_vec()))
                .collect(),
        ),
    );
    let mut xml = Vec::new();
    Value::Dictionary(root).to_writer_xml(&mut xml).unwrap();

    xcloom_test_support::cms_signed_data(&xml)
}

fn strs(v: &[&str]) -> Value {
    Value::Array(v.iter().map(|s| Value::String((*s).into())).collect())
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
fn assert_codesign_and_plutil_accept(app: &Path) {
    use std::process::Command;
    let out = Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict", "-vv"])
        .arg(app)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "codesign --verify --deep --strict rejected {}: {}",
        app.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    for info in [
        app.join("Info.plist"),
        app.join("PlugIns/widget.appex/Info.plist"),
        app.join("Watch/CompanionWatch.app/Info.plist"),
    ] {
        let lint = Command::new("/usr/bin/plutil")
            .arg("-lint")
            .arg(&info)
            .output()
            .unwrap();
        assert!(
            lint.status.success(),
            "plutil -lint failed on {}",
            info.display()
        );
    }
}

#[test]
fn third_party_url_schemes_are_preserved_and_include_exclude_are_honored() {
    let tmp = tempfile::tempdir().unwrap();
    let src_app = build_fixture_ios_app_with_extensions_and_watch(
        &tmp.path().join("src"),
        "com.acme.social",
        "Social",
        &[
            "social",
            "fb1234567890",
            "com.googleusercontent.apps.123456-abcdef",
            "social-share",
            "wx0123456789abcdef",
        ],
        &[("PlugIns", "com.acme.social.widget")],
        "com.acme.social.watch",
        "com.acme.social.watch.ext",
    );
    let opts = SideBySideOptions {
        badge_icons: false,
        url_scheme_exclude: vec!["social-share".into()],
        ..SideBySideOptions::default()
    };
    let dst1 = tmp.path().join("o1/Sample.app");
    let rep = prepare_side_by_side_app(&src_app, &dst1, &opts, None).unwrap();
    assert_eq!(
        rep.url_schemes,
        vec![
            "dev-social",
            "fb1234567890",
            "com.googleusercontent.apps.123456-abcdef",
            "social-share",
            "wx0123456789abcdef"
        ]
    );
    assert_eq!(rep.preserved_url_schemes.len(), 4);
    assert!(rep
        .warnings
        .iter()
        .any(|w| w.contains("fb1234567890") && w.contains("Facebook")));
    assert!(rep.warnings.iter().any(|w| w.contains("Google Sign-In")));

    // Idempotent: a second pass over the output changes nothing.
    let dst2 = tmp.path().join("o2/Sample.app");
    let rep2 = prepare_side_by_side_app(&dst1, &dst2, &opts, None).unwrap();
    assert_eq!(rep2.url_schemes, rep.url_schemes);
    assert_eq!(snapshot_dir_bytes(&dst2), snapshot_dir_bytes(&dst1));

    // Explicit include renames a detected third-party scheme.
    let incl = SideBySideOptions {
        badge_icons: false,
        url_scheme_include: vec!["fb1234567890".into()],
        ..SideBySideOptions::default()
    };
    let rep3 =
        prepare_side_by_side_app(&src_app, &tmp.path().join("o3/Sample.app"), &incl, None).unwrap();
    assert!(rep3.url_schemes.contains(&"dev-fb1234567890".to_string()));
    assert!(rep3
        .url_schemes
        .contains(&"com.googleusercontent.apps.123456-abcdef".to_string()));

    for (scheme, owner) in [
        ("fb1234567890", Some("Facebook Login")),
        ("com.googleusercontent.apps.1-x", Some("Google Sign-In")),
        ("msauth.com.acme.social", Some("Microsoft MSAL")),
        ("db-abc123", Some("Dropbox")),
        ("tencent1105602", Some("QQ / Tencent")),
        ("social", None),
        ("fb", None),
        ("feedback", None),
    ] {
        assert_eq!(third_party_url_scheme_owner(scheme), owner, "{scheme}");
    }
}

#[test]
fn entitlement_subset_check_names_each_ungranted_entitlement() {
    let mut prof = Dictionary::new();
    prof.insert(
        "application-identifier".into(),
        Value::String("T1.com.acme.*".into()),
    );
    prof.insert("keychain-access-groups".into(), strs(&["T1.*"]));
    prof.insert(
        "com.apple.security.application-groups".into(),
        strs(&["group.com.acme.app.dev"]),
    );
    prof.insert(
        "com.apple.developer.associated-domains".into(),
        Value::String("*".into()),
    );
    prof.insert("get-task-allow".into(), Value::Boolean(true));

    let mut ok = Dictionary::new();
    ok.insert(
        "application-identifier".into(),
        Value::String("T1.com.acme.app.dev".into()),
    );
    ok.insert(
        "keychain-access-groups".into(),
        strs(&["T1.com.acme.app.dev"]),
    );
    ok.insert(
        "com.apple.security.application-groups".into(),
        strs(&["group.com.acme.app.dev"]),
    );
    ok.insert(
        "com.apple.developer.associated-domains".into(),
        strs(&["applinks:acme.com"]),
    );
    ok.insert("get-task-allow".into(), Value::Boolean(true));
    assert!(entitlement_violations(&ok, &prof).is_empty());

    let mut bad = ok.clone();
    bad.insert(
        "com.apple.security.application-groups".into(),
        strs(&["group.com.acme.app"]),
    );
    bad.insert(
        "com.apple.developer.icloud-container-identifiers".into(),
        strs(&["iCloud.com.acme.app"]),
    );
    bad.insert("keychain-access-groups".into(), strs(&["T2.com.acme.app"]));
    let v = entitlement_violations(&bad, &prof);
    assert_eq!(v.len(), 3, "{v:?}");
    assert!(v
        .iter()
        .any(|x| x.contains("application-groups") && x.contains("group.com.acme.app")));
    assert!(v.iter().any(|x| x.contains("icloud-container-identifiers")
        && x.contains("not in the provisioning profile")));
    assert!(v
        .iter()
        .any(|x| x.contains("keychain-access-groups") && x.contains("T2.com.acme.app")));

    let mut gta = Dictionary::new();
    gta.insert("get-task-allow".into(), Value::Boolean(true));
    let mut dist = Dictionary::new();
    dist.insert("get-task-allow".into(), Value::Boolean(false));
    assert_eq!(entitlement_violations(&gta, &dist).len(), 1);
    assert!(entitlement_violations(&dist, &gta).is_empty());
}

#[test]
fn entitlements_policy_rewrites_or_strips_shared_data_containers_idempotently() {
    let mut ent = Dictionary::new();
    ent.insert(
        "keychain-access-groups".into(),
        strs(&["T1.com.acme.app", "T1.*"]),
    );
    ent.insert(
        "com.apple.security.application-groups".into(),
        strs(&["group.com.acme.app"]),
    );
    ent.insert(
        "com.apple.developer.icloud-container-identifiers".into(),
        strs(&["iCloud.com.acme.app"]),
    );
    ent.insert(
        "com.apple.developer.ubiquity-kvstore-identifier".into(),
        Value::String("T1.com.acme.app".into()),
    );
    ent.insert(
        "com.apple.developer.associated-domains".into(),
        strs(&["applinks:acme.com"]),
    );
    ent.insert(
        "aps-environment".into(),
        Value::String("development".into()),
    );

    let mut verify = ent.clone();
    assert!(
        apply_shared_data_entitlements_policy(&mut verify, EntitlementsPolicy::Verify, ".dev")
            .is_empty()
    );
    assert_eq!(verify, ent);

    let mut rw = ent.clone();
    let changes =
        apply_shared_data_entitlements_policy(&mut rw, EntitlementsPolicy::Rewrite, ".dev");
    assert_eq!(
        rw.get("keychain-access-groups"),
        Some(&strs(&["T1.com.acme.app.dev", "T1.*"]))
    );
    assert_eq!(
        rw.get("com.apple.security.application-groups"),
        Some(&strs(&["group.com.acme.app.dev"]))
    );
    assert_eq!(
        rw.get("com.apple.developer.icloud-container-identifiers"),
        Some(&strs(&["iCloud.com.acme.app.dev"]))
    );
    assert_eq!(
        rw.get("com.apple.developer.ubiquity-kvstore-identifier")
            .and_then(Value::as_string),
        Some("T1.com.acme.app.dev")
    );
    assert!(!rw.contains_key("com.apple.developer.associated-domains"));
    assert_eq!(rw.get("aps-environment"), ent.get("aps-environment"));
    assert_eq!(changes.len(), 5, "{changes:?}");
    let mut again = rw.clone();
    assert!(
        apply_shared_data_entitlements_policy(&mut again, EntitlementsPolicy::Rewrite, ".dev")
            .is_empty()
    );
    assert_eq!(again, rw);

    let mut st = ent.clone();
    apply_shared_data_entitlements_policy(&mut st, EntitlementsPolicy::Strip, ".dev");
    for k in SHARED_DATA_ENTITLEMENT_KEYS {
        assert!(!st.contains_key(k), "{k} not stripped");
    }
    assert!(st.contains_key("aps-environment"));
    assert_eq!(
        "rewrite".parse::<EntitlementsPolicy>().unwrap(),
        EntitlementsPolicy::Rewrite
    );
    assert!("bogus".parse::<EntitlementsPolicy>().is_err());
}

#[cfg(feature = "oracle-tests")]
#[test]
fn device_gate_requires_profiles_for_every_extension_and_accepts_a_fully_provisioned_build() {
    // The byte-for-byte idempotence check below signs twice with a certificate; CMS embeds the
    // signing second, so pin it rather than depend on both runs landing in the same second.
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    xcloom_sign::der_cms::pin_cms_signing_time(Some(now_secs));
    let tmp = tempfile::tempdir().unwrap();
    let team = "TEAM445566";
    let src_app = build_fixture_ios_app_with_extensions_and_watch(
        &tmp.path().join("src"),
        "com.acme.nova",
        "Nova",
        &["nova"],
        &[("PlugIns", "com.acme.nova.widget")],
        "com.acme.nova.watch",
        "com.acme.nova.watch.ext",
    );
    // Production signature carries shared-data entitlements pointing at the production app.
    let mut prod_ent = Dictionary::new();
    prod_ent.insert(
        "application-identifier".into(),
        Value::String(format!("{team}.com.acme.nova")),
    );
    prod_ent.insert(
        "com.apple.developer.team-identifier".into(),
        Value::String(team.into()),
    );
    prod_ent.insert(
        "com.apple.security.application-groups".into(),
        strs(&["group.com.acme.nova"]),
    );
    let mut init = BTreeMap::new();
    init.insert(src_app.clone(), prod_ent);
    sign_app_tree_pure(&src_app, team, &init, &SigningMaterial::AdHoc).unwrap();

    let mat = test_signing_material();
    let leaf = signing_leaf_certificate(mat).unwrap().to_vec();
    let devices = ["00008140-000A1B2C3D4E5F60"];
    let dev_groups = [(
        "com.apple.security.application-groups",
        strs(&["group.com.acme.nova.dev"]),
    )];
    let write_prof =
        |name: &str, app_id: &str, certs: &[&[u8]], devs: &[&str], extra: &[(&str, Value)]| {
            let p = tmp.path().join(name);
            fs::write(
                &p,
                build_device_profile(team, app_id, devs, true, certs, extra),
            )
            .unwrap();
            p
        };
    let root_prof = write_prof(
        "root.mobileprovision",
        &format!("{team}.com.acme.nova.dev"),
        &[&leaf],
        &devices,
        &dev_groups,
    );
    let widget_prof = write_prof(
        "widget.mobileprovision",
        &format!("{team}.com.acme.nova.dev.widget"),
        &[&leaf],
        &devices,
        &[],
    );
    let watch_prof = write_prof(
        "watch.mobileprovision",
        &format!("{team}.com.acme.nova.dev.watch*"),
        &[&leaf],
        &devices,
        &[],
    );

    // 1. Root-only profile: extensions end up unprovisioned -> warned and NOT installable.
    let dst_root_only = tmp.path().join("root_only/Sample.app");
    let rep = prepare_side_by_side_app(
        &src_app,
        &dst_root_only,
        &SideBySideOptions {
            team_id: team.into(),
            profile_path: Some(root_prof.clone()),
            entitlements_policy: EntitlementsPolicy::Rewrite,
            ..SideBySideOptions::default()
        },
        Some(mat),
    )
    .unwrap();
    assert!(rep
        .warnings
        .iter()
        .any(|w| w.contains("--extension-profile") && w.contains("com.acme.nova.dev.widget")));
    let gate = check_device_installability(&dst_root_only, Some(&leaf)).unwrap();
    assert!(!gate.installable);
    let lines = gate.problem_lines().join("\n");
    assert!(
        lines.contains("PlugIns/widget.appex") && lines.contains("no embedded.mobileprovision"),
        "{lines}"
    );

    // 2. Per-extension profiles + rewrite policy: every bundle provisioned, gate passes,
    //    Apple codesign and plutil accept the output.
    let dst = tmp.path().join("full/Sample.app");
    let full_opts = SideBySideOptions {
        team_id: team.into(),
        profile_path: Some(root_prof.clone()),
        extra_profile_paths: vec![widget_prof.clone(), watch_prof.clone()],
        entitlements_policy: EntitlementsPolicy::Rewrite,
        ..SideBySideOptions::default()
    };
    let rep = prepare_side_by_side_app(&src_app, &dst, &full_opts, Some(mat)).unwrap();
    assert!(
        rep.entitlement_changes
            .iter()
            .any(|c| c.contains("group.com.acme.nova.dev")),
        "{:?}",
        rep.entitlement_changes
    );
    assert!(
        !rep.warnings
            .iter()
            .any(|w| w.contains("--extension-profile")),
        "{:?}",
        rep.warnings
    );
    assert_eq!(
        fs::read(dst.join("PlugIns/widget.appex/embedded.mobileprovision")).unwrap(),
        fs::read(&widget_prof).unwrap()
    );
    let gate = check_device_installability(&dst, Some(&leaf)).unwrap();
    assert!(gate.installable, "{}", gate.problem_lines().join("\n"));
    assert_eq!(gate.bundles.len(), 4);
    assert!(gate
        .bundles
        .iter()
        .all(|b| b.profile_kind.as_deref() == Some("development") && b.provisioned_devices == 1));
    #[cfg(target_os = "macos")]
    assert_codesign_and_plutil_accept(&dst);

    // Idempotent re-run over the output yields identical bytes.
    let dst2 = tmp.path().join("full2/Sample.app");
    prepare_side_by_side_app(&dst, &dst2, &full_opts, Some(mat)).unwrap();
    let (snap_a, snap_b) = (snapshot_dir_bytes(&dst), snapshot_dir_bytes(&dst2));
    let differing: Vec<&String> = snap_a
        .keys()
        .chain(snap_b.keys())
        .filter(|k| snap_a.get(*k) != snap_b.get(*k))
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    assert!(
        differing.is_empty(),
        "re-run changed these files: {differing:?}"
    );

    // 3. Verify policy keeps the production App Group, which the dev profile does not grant:
    //    the gate names the entitlement instead of letting install fail silently.
    let dst_verify = tmp.path().join("verify/Sample.app");
    let rep = prepare_side_by_side_app(
        &src_app,
        &dst_verify,
        &SideBySideOptions {
            entitlements_policy: EntitlementsPolicy::Verify,
            ..full_opts.clone()
        },
        Some(mat),
    )
    .unwrap();
    assert!(rep
        .warnings
        .iter()
        .any(|w| w.contains("group.com.acme.nova") && w.contains("--entitlements rewrite")));
    let gate = check_device_installability(&dst_verify, Some(&leaf)).unwrap();
    assert!(!gate.installable);
    assert!(gate
        .problem_lines()
        .iter()
        .any(|l| l.contains("application-groups") && l.contains("group.com.acme.nova")));

    // 4. Ad-hoc output, App Store profile, and a certificate the profile does not list are rejected.
    let dst_adhoc = tmp.path().join("adhoc/Sample.app");
    prepare_side_by_side_app(
        &src_app,
        &dst_adhoc,
        &full_opts,
        Some(&SigningMaterial::AdHoc),
    )
    .unwrap();
    let gate = check_device_installability(&dst_adhoc, None).unwrap();
    assert!(gate
        .problem_lines()
        .iter()
        .any(|l| l.contains("ad-hoc signature")));

    let store_prof = write_prof(
        "store.mobileprovision",
        &format!("{team}.*"),
        &[&leaf],
        &[],
        &dev_groups,
    );
    let dst_store = tmp.path().join("store/Sample.app");
    prepare_side_by_side_app(
        &src_app,
        &dst_store,
        &SideBySideOptions {
            profile_path: Some(store_prof),
            extra_profile_paths: Vec::new(),
            ..full_opts.clone()
        },
        Some(mat),
    )
    .unwrap();
    let gate = check_device_installability(&dst_store, Some(&leaf)).unwrap();
    assert!(gate
        .problem_lines()
        .iter()
        .any(|l| l.contains("App Store / TestFlight distribution profile")));

    let other_cert = b"not-the-signing-certificate".to_vec();
    let gate = check_device_installability(&dst, Some(&other_cert)).unwrap();
    assert!(gate
        .problem_lines()
        .iter()
        .any(|l| l.contains("DeveloperCertificates")));
}

#[test]
fn macos_only_entitlements_leave_ios_bundles_and_stay_on_macos_bundles() {
    let mut ent = Dictionary::new();
    ent.insert(
        "com.apple.security.app-sandbox".into(),
        Value::Boolean(true),
    );
    ent.insert(
        "com.apple.security.files.user-selected.read-only".into(),
        Value::Boolean(true),
    );
    ent.insert(
        "com.apple.security.application-groups".into(),
        strs(&["group.com.acme.nova"]),
    );
    ent.insert("get-task-allow".into(), Value::Boolean(true));

    let mut mac = ent.clone();
    assert!(drop_macos_only_entitlements(&mut mac, true).is_empty());
    assert_eq!(mac, ent);

    let mut ios = ent.clone();
    let changes = drop_macos_only_entitlements(&mut ios, false);
    assert_eq!(
        changes,
        [
            "removed macOS-only `com.apple.security.app-sandbox`",
            "removed macOS-only `com.apple.security.files.user-selected.read-only`",
        ]
    );
    // App Groups use a `com.apple.security.` key on iOS too and are kept.
    assert_eq!(
        ios.keys().map(String::as_str).collect::<Vec<_>>(),
        ["com.apple.security.application-groups", "get-task-allow"]
    );
    assert!(drop_macos_only_entitlements(&mut ios, false).is_empty());
}

#[cfg(feature = "oracle-tests")]
#[test]
fn multiplatform_sandbox_entitlements_do_not_block_an_ios_device_install() {
    let tmp = tempfile::tempdir().unwrap();
    let team = "TEAM445566";
    let src_app = build_fixture_ios_app_with_extensions_and_watch(
        &tmp.path().join("src"),
        "com.acme.nova",
        "Nova",
        &["nova"],
        &[("PlugIns", "com.acme.nova.widget")],
        "com.acme.nova.watch",
        "com.acme.nova.watch.ext",
    );
    // One entitlements file shared with the macOS build, as in a multiplatform target.
    let shared = |bid: &str| {
        let mut ent = Dictionary::new();
        ent.insert(
            "application-identifier".into(),
            Value::String(format!("{team}.{bid}")),
        );
        ent.insert(
            "com.apple.security.app-sandbox".into(),
            Value::Boolean(true),
        );
        ent.insert(
            "com.apple.security.files.user-selected.read-only".into(),
            Value::Boolean(true),
        );
        ent
    };
    let mut init = BTreeMap::new();
    init.insert(src_app.clone(), shared("com.acme.nova"));
    init.insert(
        src_app.join("PlugIns/widget.appex"),
        shared("com.acme.nova.widget"),
    );
    sign_app_tree_pure(&src_app, team, &init, &SigningMaterial::AdHoc).unwrap();
    assert!(
        read_archived_entitlements(&src_app.join("PlugIns/widget.appex"))
            .contains_key("com.apple.security.app-sandbox")
    );

    let mat = test_signing_material();
    let leaf = signing_leaf_certificate(mat).unwrap().to_vec();
    let devices = ["00008140-000A1B2C3D4E5F60"];
    let write_prof = |name: &str, app_id: &str| {
        let p = tmp.path().join(name);
        let bytes = build_device_profile(team, app_id, &devices, true, &[&leaf], &[]);
        fs::write(&p, bytes).unwrap();
        p
    };
    for policy in [EntitlementsPolicy::Strip, EntitlementsPolicy::Verify] {
        let dst = tmp.path().join(format!("{policy:?}/Sample.app"));
        let rep = prepare_side_by_side_app(
            &src_app,
            &dst,
            &SideBySideOptions {
                team_id: team.into(),
                profile_path: Some(write_prof(
                    "root.mobileprovision",
                    &format!("{team}.com.acme.nova.dev"),
                )),
                extra_profile_paths: vec![
                    write_prof(
                        "widget.mobileprovision",
                        &format!("{team}.com.acme.nova.dev.widget"),
                    ),
                    write_prof(
                        "watch.mobileprovision",
                        &format!("{team}.com.acme.nova.dev.watch*"),
                    ),
                ],
                entitlements_policy: policy,
                ..SideBySideOptions::default()
            },
            Some(mat),
        )
        .unwrap();
        assert!(
            rep.entitlement_changes.iter().any(|c| c
                == "PlugIns/widget.appex: removed macOS-only `com.apple.security.app-sandbox`"),
            "{policy:?}: {:?}",
            rep.entitlement_changes
        );
        for bundle in [dst.clone(), dst.join("PlugIns/widget.appex")] {
            let ent = read_archived_entitlements(&bundle);
            assert!(
                !ent.keys().any(|k| k.starts_with("com.apple.security.")),
                "{policy:?} {}: {ent:?}",
                bundle.display()
            );
        }
        let gate = check_device_installability(&dst, Some(&leaf)).unwrap();
        assert!(
            gate.installable,
            "{policy:?}: {}",
            gate.problem_lines().join("\n")
        );
    }
}

/// `--entitlements auto`: the `.dev` profile grants one of two App Groups and no WeatherKit; the
/// build keeps the granted group, drops the rest with a note each, and installs. `verify` keeps
/// them all and the device-install gate refuses the build.
#[test]
fn auto_entitlements_keep_what_the_profile_grants_and_report_the_rest() {
    let tmp = tempfile::tempdir().unwrap();
    let team = "TEAM778899";
    let src_app = build_fixture_ios_app_with_extensions_and_watch(
        &tmp.path().join("src"),
        "com.acme.sky",
        "Sky",
        &["sky"],
        &[],
        "com.acme.sky.watch",
        "com.acme.sky.watch.ext",
    );
    let mut compiled = Dictionary::new();
    compiled.insert(
        "application-identifier".into(),
        Value::String(format!("{team}.com.acme.sky")),
    );
    compiled.insert(
        "com.apple.security.application-groups".into(),
        Value::Array(vec![
            Value::String("group.com.acme.sky".into()),
            Value::String("group.com.acme.shared".into()),
        ]),
    );
    compiled.insert(
        "com.apple.developer.weatherkit".into(),
        Value::Boolean(true),
    );
    // The nested Watch app asks for WeatherKit too; its profile grants nothing extra.
    let mut watch_compiled = Dictionary::new();
    watch_compiled.insert(
        "com.apple.developer.weatherkit".into(),
        Value::Boolean(true),
    );
    let mut init = BTreeMap::new();
    init.insert(src_app.clone(), compiled);
    init.insert(src_app.join("Watch/CompanionWatch.app"), watch_compiled);
    sign_app_tree_pure(&src_app, team, &init, &SigningMaterial::AdHoc).unwrap();

    let mat = test_signing_material();
    let leaf = signing_leaf_certificate(mat).unwrap().to_vec();
    let devices = ["00008140-000A1B2C3D4E5F61"];
    let prof = |name: &str, app_id: &str, extra: &[(&str, Value)]| {
        let p = tmp.path().join(name);
        fs::write(
            &p,
            build_device_profile(team, app_id, &devices, true, &[&leaf], extra),
        )
        .unwrap();
        p
    };
    let root = prof(
        "root.mobileprovision",
        &format!("{team}.com.acme.sky.dev"),
        &[(
            "com.apple.security.application-groups",
            Value::Array(vec![Value::String("group.com.acme.sky".into())]),
        )],
    );
    let watch = prof(
        "watch.mobileprovision",
        &format!("{team}.com.acme.sky.dev.watch*"),
        &[],
    );
    let sign = |policy: EntitlementsPolicy| {
        let dst = tmp.path().join(format!("{policy:?}/Sky.app"));
        let rep = prepare_side_by_side_app(
            &src_app,
            &dst,
            &SideBySideOptions {
                team_id: team.into(),
                profile_path: Some(root.clone()),
                extra_profile_paths: vec![watch.clone()],
                entitlements_policy: policy,
                ..SideBySideOptions::default()
            },
            Some(mat),
        )
        .unwrap();
        (dst, rep)
    };

    let (dst, rep) = sign(EntitlementsPolicy::Auto);
    let ent = read_archived_entitlements(&dst);
    assert_eq!(
        ent.get("com.apple.security.application-groups"),
        Some(&Value::Array(vec![Value::String(
            "group.com.acme.sky".into()
        )])),
        "{ent:?}"
    );
    assert!(
        !ent.contains_key("com.apple.developer.weatherkit"),
        "{ent:?}"
    );
    let notes = rep.entitlement_changes.join("\n");
    assert!(
        notes.contains("main app: removed `com.apple.developer.weatherkit`"),
        "{notes}"
    );
    assert!(
        notes.contains("main app: narrowed `com.apple.security.application-groups`"),
        "{notes}"
    );
    assert!(
        notes.contains("Watch/CompanionWatch.app: removed `com.apple.developer.weatherkit`"),
        "nested bundles are narrowed and noted too: {notes}"
    );
    assert!(
        !read_archived_entitlements(&dst.join("Watch/CompanionWatch.app"))
            .contains_key("com.apple.developer.weatherkit")
    );
    let gate = check_device_installability(&dst, Some(&leaf)).unwrap();
    assert!(gate.installable, "{}", gate.problem_lines().join("\n"));

    let (dst, _) = sign(EntitlementsPolicy::Verify);
    let gate = check_device_installability(&dst, Some(&leaf)).unwrap();
    assert!(!gate.installable, "verify keeps the ungranted entitlements");
    assert!(
        gate.problem_lines().join("\n").contains("weatherkit"),
        "{}",
        gate.problem_lines().join("\n")
    );
    assert_eq!(
        "auto".parse::<EntitlementsPolicy>().unwrap(),
        EntitlementsPolicy::Auto
    );
}

#[test]
fn itms_services_requires_device_reachable_https() {
    assert!(itms_services_url_problem("https://ota.example.com/x").is_none());
    assert!(itms_services_url_problem("https://abc.trycloudflare.com").is_none());
    for bad in [
        "http://127.0.0.1:8080",
        "http://192.168.1.10:8080",
        "https://127.0.0.1:8443",
        "https://localhost",
        "https://[::1]:443",
    ] {
        assert!(itms_services_url_problem(bad).is_some(), "{bad}");
    }
}

#[test]
fn side_by_side_rejects_loopback_pairing_url_and_injects_runtime_dylib_and_pairing_keys() {
    let tmp = tempfile::tempdir().unwrap();
    let src_app = build_fixture_ios_app_with_extensions_and_watch(
        &tmp.path().join("src"),
        "com.acme.preview",
        "Preview",
        &["preview"],
        &[],
        "com.acme.preview.watch",
        "com.acme.preview.watch.ext",
    );
    let rt_dylib = tmp.path().join("libXCLoomRuntime.dylib");
    fs::write(&rt_dylib, synth_test_macho_arm64()).unwrap();

    for bad_url in [
        "https://127.0.0.1:8443",
        "https://localhost:8443",
        "http://127.0.0.1:9000",
        "http://relay.example.com",
    ] {
        let mut bad_pairing = BTreeMap::new();
        bad_pairing.insert("XCLoomTunnelUrl".into(), bad_url.into());
        let err = prepare_side_by_side_app(
            &src_app,
            &tmp.path().join("bad_out/Sample.app"),
            &SideBySideOptions {
                badge_icons: false,
                inject_runtime_dylib: Some(rt_dylib.clone()),
                tunnel_pairing_plist: bad_pairing,
                ..SideBySideOptions::default()
            },
            None,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("XCLoomTunnelUrl"),
            "expected XCLoomTunnelUrl rejection for {bad_url}, got: {err:#}"
        );
    }

    let mut pairing = BTreeMap::new();
    pairing.insert(
        "XCLoomTunnelUrl".into(),
        "https://preview-edge.trycloudflare.com".into(),
    );
    pairing.insert("XCLoomRoomId".into(), "room-abc-123".into());
    pairing.insert("XCLoomRoomToken".into(), "tok-xyz-789".into());
    pairing.insert("XCLoomHostPubkey".into(), "04aabbccdd".into());
    pairing.insert("XCLoomPairSecret".into(), "secret-256-bit".into());

    let dst_app = tmp.path().join("ok_out/Sample.app");
    let rep = prepare_side_by_side_app(
        &src_app,
        &dst_app,
        &SideBySideOptions {
            team_id: "TEAM889900".into(),
            badge_icons: false,
            inject_runtime_dylib: Some(rt_dylib),
            tunnel_pairing_plist: pairing,
            inject_mic_usage_description: Some(
                "Microphone is used to record voice pin annotations.".into(),
            ),
            ..SideBySideOptions::default()
        },
        Some(&SigningMaterial::AdHoc),
    )
    .unwrap();
    assert!(rep.injected_runtime_dylib);
    assert!(dst_app.join("Frameworks/libXCLoomRuntime.dylib").is_file());

    let dylibs = xcloom_core::macho::parse_macho_dylib_loads(&dst_app.join("Sample")).unwrap();
    assert!(dylibs
        .iter()
        .any(|d| d.path == "@executable_path/Frameworks/libXCLoomRuntime.dylib"));

    let (pl, _) = read_plist_preserving_format(&dst_app.join("Info.plist")).unwrap();
    assert_eq!(
        pl.get("XCLoomTunnelUrl").and_then(Value::as_string),
        Some("https://preview-edge.trycloudflare.com")
    );
    assert_eq!(
        pl.get("XCLoomRoomId").and_then(Value::as_string),
        Some("room-abc-123")
    );
    assert_eq!(
        pl.get("XCLoomRoomToken").and_then(Value::as_string),
        Some("tok-xyz-789")
    );
    assert_eq!(
        pl.get("XCLoomHostPubkey").and_then(Value::as_string),
        Some("04aabbccdd")
    );
    assert_eq!(
        pl.get("XCLoomPairSecret").and_then(Value::as_string),
        Some("secret-256-bit")
    );
    assert_eq!(
        pl.get("NSMicrophoneUsageDescription")
            .and_then(Value::as_string),
        Some("Microphone is used to record voice pin annotations.")
    );
    assert!(verify_signature_pure(&dst_app).unwrap().valid);
    assert!(
        verify_signature_pure(&dst_app.join("Frameworks/libXCLoomRuntime.dylib"))
            .unwrap()
            .valid
    );
}

#[test]
fn pair_claim_ids_are_pcl_and_32_lowercase_hex() {
    assert_eq!(
        pair_claim_id_problem("pcl_0123456789abcdef0123456789abcdef"),
        None
    );
    for bad in [
        "",
        "pcl_",
        "0123456789abcdef0123456789abcdef",
        "PCL_0123456789abcdef0123456789abcdef",
        "pcl_0123456789ABCDEF0123456789abcdef",
        "pcl_0123456789abcdef0123456789abcde",
        "pcl_0123456789abcdef0123456789abcdef0",
        "pcl_0123456789abcdef0123456789abcdeg",
    ] {
        assert!(pair_claim_id_problem(bad).is_some(), "{bad}");
    }
}

#[test]
fn side_by_side_writes_relay_pairing_keys_and_camera_text_only_when_absent() {
    let tmp = tempfile::tempdir().unwrap();
    let src_app = build_fixture_ios_app_with_extensions_and_watch(
        &tmp.path().join("src"),
        "com.acme.relaypair",
        "RelayPair",
        &[],
        &[],
        "com.acme.relaypair.watch",
        "com.acme.relaypair.watch.ext",
    );
    let camera_text =
        "Scan the XCLoom QR code in your terminal to pair this dev build with your Mac.";
    let claim = "pcl_0123456789abcdef0123456789abcdef";
    let relay_keys = |relay: &str, claim_id: &str| {
        BTreeMap::from([
            (PLIST_KEY_RELAY_URL.to_string(), relay.to_string()),
            (PLIST_KEY_PAIR_CLAIM_ID.to_string(), claim_id.to_string()),
            ("XCLoomHostPubkey".to_string(), "BAABBCC".to_string()),
        ])
    };

    // Bad relay URLs and claim ids are refused before anything is written.
    for (relay, claim_id, needle) in [
        ("https://127.0.0.1:8443", claim, PLIST_KEY_RELAY_URL),
        ("http://relay.example.com", claim, PLIST_KEY_RELAY_URL),
        ("https://relay.example.com/", claim, "must not end with '/'"),
        (
            "https://relay.example.com",
            "pcl_XYZ",
            PLIST_KEY_PAIR_CLAIM_ID,
        ),
        (
            "https://relay.example.com",
            "rm_0123456789abcdef0123456789abcdef",
            "pcl_",
        ),
    ] {
        let dst = tmp.path().join("bad/RelayPair.app");
        let err = prepare_side_by_side_app(
            &src_app,
            &dst,
            &SideBySideOptions {
                badge_icons: false,
                tunnel_pairing_plist: relay_keys(relay, claim_id),
                ..SideBySideOptions::default()
            },
            None,
        )
        .unwrap_err();
        assert!(
            format!("{err:#}").contains(needle),
            "{relay} {claim_id}: {err:#}"
        );
        assert!(!dst.exists(), "nothing is cloned for a refused key");
    }

    let dst = tmp.path().join("ok/RelayPair.app");
    prepare_side_by_side_app(
        &src_app,
        &dst,
        &SideBySideOptions {
            badge_icons: false,
            tunnel_pairing_plist: relay_keys("https://relay.example.com", claim),
            inject_camera_usage_description: Some(camera_text.into()),
            ..SideBySideOptions::default()
        },
        None,
    )
    .unwrap();
    let (pl, _) = read_plist_preserving_format(&dst.join("Info.plist")).unwrap();
    assert_eq!(
        pl.get(PLIST_KEY_RELAY_URL).and_then(Value::as_string),
        Some("https://relay.example.com")
    );
    assert_eq!(
        pl.get(PLIST_KEY_PAIR_CLAIM_ID).and_then(Value::as_string),
        Some(claim)
    );
    assert_eq!(
        pl.get("NSCameraUsageDescription")
            .and_then(Value::as_string),
        Some(camera_text)
    );

    // Without the option, no camera text is added.
    let plain = tmp.path().join("plain/RelayPair.app");
    prepare_side_by_side_app(
        &src_app,
        &plain,
        &SideBySideOptions {
            badge_icons: false,
            ..SideBySideOptions::default()
        },
        None,
    )
    .unwrap();
    let (pl, _) = read_plist_preserving_format(&plain.join("Info.plist")).unwrap();
    assert!(pl.get("NSCameraUsageDescription").is_none());
    assert!(pl.get(PLIST_KEY_PAIR_CLAIM_ID).is_none());

    // An app that already explains its camera use keeps its own text; an empty one is replaced.
    for (existing, expected) in [
        (
            "Scans receipts for expense reports.",
            "Scans receipts for expense reports.",
        ),
        ("   ", camera_text),
    ] {
        let own_src = tmp
            .path()
            .join(format!("own-src-{}", existing.trim().len()));
        let own_app = own_src.join("RelayPair.app");
        fs::create_dir_all(&own_src).unwrap();
        clone_or_copy_entry(&src_app, &own_app).unwrap();
        let (mut d, fmt) = read_plist_preserving_format(&own_app.join("Info.plist")).unwrap();
        d.insert(
            "NSCameraUsageDescription".into(),
            Value::String(existing.into()),
        );
        write_plist_with_format(&own_app.join("Info.plist"), &d, fmt).unwrap();
        let own_dst = tmp
            .path()
            .join(format!("own-dst-{}/RelayPair.app", existing.trim().len()));
        prepare_side_by_side_app(
            &own_app,
            &own_dst,
            &SideBySideOptions {
                badge_icons: false,
                inject_camera_usage_description: Some(camera_text.into()),
                ..SideBySideOptions::default()
            },
            None,
        )
        .unwrap();
        let (pl, _) = read_plist_preserving_format(&own_dst.join("Info.plist")).unwrap();
        assert_eq!(
            pl.get("NSCameraUsageDescription")
                .and_then(Value::as_string),
            Some(expected)
        );
    }
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn side_by_side_real_clang_runtime_injection_verifies_developer_certs_otool_and_apple_codesign() {
    use std::process::Command;
    use xcloom_sign::der_cms::{build_self_signed_x509_cert_der, CodeSignPrivateKey};

    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("clang_src");
    fs::create_dir_all(&src_dir).unwrap();
    let app_dir = tmp.path().join("RealApp.app");
    fs::create_dir_all(&app_dir).unwrap();

    fs::write(src_dir.join("main.c"), "int main(void) { return 0; }\n").unwrap();
    fs::write(
        src_dir.join("runtime.c"),
        "__attribute__((constructor)) static void rt_init(void) {}\n",
    )
    .unwrap();

    let exe_path = app_dir.join("RealApp");
    let st_exe = Command::new("/usr/bin/clang")
        .args(["-O2", "-Wl,-headerpad,0x100"])
        .arg(src_dir.join("main.c"))
        .arg("-o")
        .arg(&exe_path)
        .output()
        .unwrap();
    assert!(st_exe.status.success());

    let rt_dylib = src_dir.join("libXCLoomRuntime.dylib");
    let st_rt = Command::new("/usr/bin/clang")
        .args([
            "-dynamiclib",
            "-O2",
            "-install_name",
            "@executable_path/Frameworks/libXCLoomRuntime.dylib",
        ])
        .arg(src_dir.join("runtime.c"))
        .arg("-o")
        .arg(&rt_dylib)
        .output()
        .unwrap();
    assert!(st_rt.status.success());

    let mut info = Dictionary::new();
    info.insert("CFBundleExecutable".into(), Value::String("RealApp".into()));
    info.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.realpreview".into()),
    );
    info.insert(
        "CFBundleDisplayName".into(),
        Value::String("RealPreview".into()),
    );
    info.insert("CFBundleVersion".into(), Value::String("1".into()));
    info.insert(
        "CFBundleShortVersionString".into(),
        Value::String("1.0".into()),
    );
    write_plist_with_format(&app_dir.join("Info.plist"), &info, PlistFormat::Xml).unwrap();

    let mat = test_signing_material();
    let leaf = signing_leaf_certificate(mat).unwrap().to_vec();

    // 1. Mismatched signing leaf certificate against .mobileprovision DeveloperCertificates fails BEFORE signing!
    let other_key = CodeSignPrivateKey::generate_p256();
    let other_cert =
        build_self_signed_x509_cert_der(&other_key, "Apple Development: Wrong Cert", "US").unwrap();
    let wrong_mat = SigningMaterial::from_der_and_key(vec![other_cert], other_key).unwrap();
    let prof_path = tmp.path().join("dev.mobileprovision");
    fs::write(
        &prof_path,
        build_device_profile(
            "TEAM445566",
            "TEAM445566.com.acme.realpreview.dev",
            &["00008140-000A1B2C3D4E5F60"],
            true,
            &[&leaf],
            &[],
        ),
    )
    .unwrap();

    let mismatch_err = prepare_side_by_side_app(
        &app_dir,
        &tmp.path().join("mismatch_out/RealApp.app"),
        &SideBySideOptions {
            team_id: "TEAM445566".into(),
            badge_icons: false,
            profile_path: Some(prof_path.clone()),
            inject_runtime_dylib: Some(rt_dylib.clone()),
            ..SideBySideOptions::default()
        },
        Some(&wrong_mat),
    )
    .unwrap_err();
    assert!(
        mismatch_err.to_string().contains("DeveloperCertificates"),
        "expected DeveloperCertificates mismatch error, got: {mismatch_err:#}"
    );

    // 2. Matching certificate injects LC_LOAD_DYLIB, embeds Frameworks/libXCLoomRuntime.dylib,
    //    signs nested dylib + .app via sign_app_tree_pure, and passes otool -L + codesign --verify --deep --strict!
    let mut pairing = BTreeMap::new();
    pairing.insert(
        "XCLoomTunnelUrl".into(),
        "https://relay.xcloom.example.com".into(),
    );
    pairing.insert("XCLoomRoomId".into(), "room-live-1".into());
    pairing.insert("XCLoomRoomToken".into(), "tok-live-1".into());
    pairing.insert("XCLoomHostPubkey".into(), "0411223344".into());
    pairing.insert("XCLoomPairSecret".into(), "pair-secret-abc".into());

    let dst_app = tmp.path().join("signed_out/RealApp.app");
    let rep = prepare_side_by_side_app(
        &app_dir,
        &dst_app,
        &SideBySideOptions {
            team_id: "TEAM445566".into(),
            badge_icons: false,
            profile_path: Some(prof_path.clone()),
            inject_runtime_dylib: Some(rt_dylib.clone()),
            tunnel_pairing_plist: pairing,
            inject_mic_usage_description: Some("Voice pin annotations".into()),
            ..SideBySideOptions::default()
        },
        Some(mat),
    )
    .unwrap();
    assert!(rep.injected_runtime_dylib);

    let otool = Command::new("/usr/bin/otool")
        .arg("-L")
        .arg(dst_app.join("RealApp"))
        .output()
        .unwrap();
    assert!(otool.status.success());
    assert!(String::from_utf8_lossy(&otool.stdout)
        .contains("@executable_path/Frameworks/libXCLoomRuntime.dylib"));

    let cs = Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict", "-vv"])
        .arg(&dst_app)
        .output()
        .unwrap();
    assert!(
        cs.status.success(),
        "codesign --verify --deep --strict failed: {}",
        String::from_utf8_lossy(&cs.stderr)
    );
    let gate = check_device_installability(&dst_app, Some(&leaf)).unwrap();
    assert!(gate.installable, "{:?}", gate.problem_lines());

    // 3. Split runtime injection (`inject_runtime_dylibs`):
    //    (a) Kernel-only (`--no-overlay`) embeds ONLY libXCLoomHotKernel.dylib.
    let dst_kernel_only = tmp.path().join("signed_kernel_only/RealApp.app");
    let kernel_src = tmp.path().join("libXCLoomHotKernel-src.dylib");
    let overlay_src = tmp.path().join("libXCLoomDevOverlay-src.dylib");
    fs::copy(&rt_dylib, &kernel_src).unwrap();
    fs::copy(&rt_dylib, &overlay_src).unwrap();
    let rep_kernel = prepare_side_by_side_app(
        &app_dir,
        &dst_kernel_only,
        &SideBySideOptions {
            team_id: "TEAM445566".into(),
            badge_icons: false,
            profile_path: Some(prof_path.clone()),
            inject_runtime_dylibs: vec![RuntimeDylibInjection {
                source: kernel_src.clone(),
                bundle_filename: "libXCLoomHotKernel.dylib".into(),
            }],
            ..SideBySideOptions::default()
        },
        Some(mat),
    )
    .unwrap();
    assert!(rep_kernel.injected_runtime_dylib);
    assert_eq!(
        rep_kernel.injected_runtime_dylib_names,
        vec!["libXCLoomHotKernel.dylib"]
    );
    assert!(dst_kernel_only
        .join("Frameworks/libXCLoomHotKernel.dylib")
        .is_file());
    assert!(!dst_kernel_only
        .join("Frameworks/libXCLoomDevOverlay.dylib")
        .exists());
    let otool_k = Command::new("/usr/bin/otool")
        .arg("-L")
        .arg(dst_kernel_only.join("RealApp"))
        .output()
        .unwrap();
    let otool_k_str = String::from_utf8_lossy(&otool_k.stdout);
    assert!(otool_k_str.contains("@executable_path/Frameworks/libXCLoomHotKernel.dylib"));
    assert!(!otool_k_str.contains("libXCLoomDevOverlay.dylib"));

    //    (b) Kernel + Overlay embeds & signs BOTH dylibs and passes codesign --verify --deep --strict!
    let dst_split = tmp.path().join("signed_split/RealApp.app");
    let rep_split = prepare_side_by_side_app(
        &app_dir,
        &dst_split,
        &SideBySideOptions {
            team_id: "TEAM445566".into(),
            badge_icons: false,
            profile_path: Some(prof_path),
            inject_runtime_dylibs: vec![
                RuntimeDylibInjection {
                    source: kernel_src,
                    bundle_filename: "libXCLoomHotKernel.dylib".into(),
                },
                RuntimeDylibInjection {
                    source: overlay_src,
                    bundle_filename: "libXCLoomDevOverlay.dylib".into(),
                },
            ],
            ..SideBySideOptions::default()
        },
        Some(mat),
    )
    .unwrap();
    assert_eq!(
        rep_split.injected_runtime_dylib_names,
        vec!["libXCLoomHotKernel.dylib", "libXCLoomDevOverlay.dylib"]
    );
    let otool_s = Command::new("/usr/bin/otool")
        .arg("-L")
        .arg(dst_split.join("RealApp"))
        .output()
        .unwrap();
    let otool_s_str = String::from_utf8_lossy(&otool_s.stdout);
    assert!(otool_s_str.contains("@executable_path/Frameworks/libXCLoomHotKernel.dylib"));
    assert!(otool_s_str.contains("@executable_path/Frameworks/libXCLoomDevOverlay.dylib"));
    let cs_split = Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict", "-vv"])
        .arg(&dst_split)
        .output()
        .unwrap();
    assert!(
        cs_split.status.success(),
        "split dylib codesign --verify --deep --strict failed: {}",
        String::from_utf8_lossy(&cs_split.stderr)
    );
}

/// The `.dev` app registers the `xcloom` scheme so pairing links open it (the runtime handles
/// them); the scheme is added once, never `dev-` prefixed, and the app's own schemes still are.
#[test]
fn side_by_side_registers_the_xcloom_pairing_scheme_once() {
    let tmp = tempfile::tempdir().unwrap();
    let src_app = build_fixture_ios_app_with_extensions_and_watch(
        &tmp.path().join("src"),
        "com.example.pairing",
        "Pairing",
        &["pairing"],
        &[],
        "com.example.pairing.watchkitapp",
        "com.example.pairing.watchkitapp.watchkitextension",
    );
    let opts = SideBySideOptions {
        team_id: "TEAM556677".to_string(),
        register_url_schemes: vec!["xcloom".to_string()],
        ..SideBySideOptions::default()
    };
    let schemes_of = |app: &Path| -> Vec<String> {
        let (pl, _) = read_plist_preserving_format(&app.join("Info.plist")).unwrap();
        pl.get("CFBundleURLTypes")
            .and_then(Value::as_array)
            .unwrap()
            .iter()
            .filter_map(Value::as_dictionary)
            .filter_map(|d| d.get("CFBundleURLSchemes").and_then(Value::as_array))
            .flatten()
            .filter_map(Value::as_string)
            .map(String::from)
            .collect()
    };
    let dst1 = tmp.path().join("out1").join("Sample.app");
    prepare_side_by_side_app(&src_app, &dst1, &opts, Some(&SigningMaterial::AdHoc)).unwrap();
    assert_eq!(schemes_of(&dst1), vec!["dev-pairing", "xcloom"]);
    // Running again on the rewritten app changes nothing (no `dev-xcloom`, no second entry).
    let dst2 = tmp.path().join("out2").join("Sample.app");
    prepare_side_by_side_app(&dst1, &dst2, &opts, Some(&SigningMaterial::AdHoc)).unwrap();
    assert_eq!(schemes_of(&dst2), vec!["dev-pairing", "xcloom"]);

    let bad = SideBySideOptions {
        register_url_schemes: vec!["x com".to_string()],
        ..opts
    };
    let dst3 = tmp.path().join("out3").join("Sample.app");
    assert!(
        prepare_side_by_side_app(&src_app, &dst3, &bad, Some(&SigningMaterial::AdHoc)).is_err()
    );
}

/// `auto` notes compare what is signed with what the app was built with: a changed push
/// environment is reported, a data group the profile does not grant is not called "kept", and
/// an unsigned build (built with no entitlements) gets no notes.
#[test]
fn auto_notes_follow_the_built_entitlements() {
    let tmp = tempfile::tempdir().unwrap();
    let team = "TEAM778899";
    let mat = test_signing_material();
    let leaf = signing_leaf_certificate(mat).unwrap().to_vec();
    let devices = ["00008140-000A1B2C3D4E5F61"];
    let profile = tmp.path().join("root.mobileprovision");
    fs::write(
        &profile,
        build_device_profile(
            team,
            &format!("{team}.com.acme.sky.dev"),
            &devices,
            true,
            &[&leaf],
            &[("aps-environment", Value::String("development".into()))],
        ),
    )
    .unwrap();
    let sign = |name: &str, compiled: Option<Dictionary>| {
        let src_app = build_fixture_ios_app_with_extensions_and_watch(
            &tmp.path().join(name).join("src"),
            "com.acme.sky",
            "Sky",
            &["sky"],
            &[],
            "com.acme.sky.watch",
            "com.acme.sky.watch.ext",
        );
        if let Some(c) = compiled {
            let mut init = BTreeMap::new();
            init.insert(src_app.clone(), c);
            sign_app_tree_pure(&src_app, team, &init, &SigningMaterial::AdHoc).unwrap();
        }
        prepare_side_by_side_app(
            &src_app,
            &tmp.path().join(name).join("Sky.app"),
            &SideBySideOptions {
                team_id: team.into(),
                profile_path: Some(profile.clone()),
                entitlements_policy: EntitlementsPolicy::Auto,
                ..SideBySideOptions::default()
            },
            Some(mat),
        )
        .unwrap()
    };

    let mut compiled = Dictionary::new();
    compiled.insert(
        "application-identifier".into(),
        Value::String(format!("{team}.com.acme.sky")),
    );
    compiled.insert("aps-environment".into(), Value::String("production".into()));
    compiled.insert(
        "com.apple.security.application-groups".into(),
        Value::Array(vec![Value::String("group.com.acme.sky".into())]),
    );
    let rep = sign("built", Some(compiled));
    let notes = rep.entitlement_changes.join("\n");
    assert!(
        notes.contains("main app: changed `aps-environment` from `production` to `development`"),
        "{notes}"
    );
    assert!(
        notes.contains("main app: removed `com.apple.security.application-groups`"),
        "{notes}"
    );
    assert!(
        !rep.warnings
            .iter()
            .any(|w| w.contains("keeps the production data entitlements")),
        "the group was removed, so nothing is kept: {:?}",
        rep.warnings
    );

    let rep = sign("unsigned", None);
    assert!(
        rep.entitlement_changes.is_empty(),
        "an unsigned build asked for nothing: {:?}",
        rep.entitlement_changes
    );
}
