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
        cases: 2,
        max_shrink_iters: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn prop_side_by_side_idempotency_and_installd_extension_prefix_invariant(
        org in "[a-z]{3,6}",
        app_slug in "[a-z]{3,7}",
    ) {
        let case_td = tempfile::tempdir().unwrap();
        // Deterministically exhaust all 2^3 = 8 boolean combinations paired with randomized strings
        // so zero corner combinations can be missed and every TempDir cleans up on drop.
        for mask in 0u8..8 {
            let already_suffixed = (mask & 1) != 0;
            let scheme_already_prefixed = (mask & 2) != 0;
            let anomalous_ext_prefix = (mask & 4) != 0;
            let case_root = case_td.path().join(format!("m{mask}"));
            fs::create_dir_all(&case_root).unwrap();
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

    let mut plists = vec![app.join("Info.plist")];
    for sub in ["PlugIns", "Watch", "Extensions", "Frameworks"] {
        let dir = app.join(sub);
        if let Ok(rd) = fs::read_dir(&dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_dir() {
                    for cand in [p.join("Info.plist"), p.join("Contents/Info.plist")] {
                        if cand.is_file() {
                            plists.push(cand);
                        }
                    }
                }
            }
        }
    }
    plists.sort();
    plists.dedup();
    let root_info = app.join("Info.plist");
    assert!(
        root_info.is_file(),
        "root Info.plist missing at {}",
        root_info.display()
    );
    for info in plists {
        let lint = Command::new("/usr/bin/plutil")
            .arg("-lint")
            .arg(&info)
            .output()
            .unwrap();
        assert!(
            lint.status.success(),
            "plutil -lint failed on {}: {}",
            info.display(),
            String::from_utf8_lossy(&lint.stderr)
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
    let rt_dylib = tmp.path().join("libXCLoomHotKernel.dylib");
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
                inject_runtime_dylibs: kernel_injection(rt_dylib.clone()),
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
            inject_runtime_dylibs: kernel_injection(rt_dylib),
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
    assert!(dst_app
        .join("Frameworks/libXCLoomHotKernel.dylib")
        .is_file());

    let dylibs = xcloom_core::macho::parse_macho_dylib_loads(&dst_app.join("Sample")).unwrap();
    assert!(dylibs
        .iter()
        .any(|d| d.path == "@executable_path/Frameworks/libXCLoomHotKernel.dylib"));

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
        verify_signature_pure(&dst_app.join("Frameworks/libXCLoomHotKernel.dylib"))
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
    use xcloom_test_support::PlistWriteNoSyncExt;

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

    let rt_dylib = src_dir.join("libXCLoomHotKernel.dylib");
    let st_rt = Command::new("/usr/bin/clang")
        .args([
            "-dynamiclib",
            "-O2",
            "-install_name",
            "@executable_path/Frameworks/libXCLoomHotKernel.dylib",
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
            inject_runtime_dylibs: kernel_injection(rt_dylib.clone()),
            ..SideBySideOptions::default()
        },
        Some(&wrong_mat),
    )
    .unwrap_err();
    assert!(
        mismatch_err.to_string().contains("DeveloperCertificates"),
        "expected DeveloperCertificates mismatch error, got: {mismatch_err:#}"
    );

    // 2. Matching certificate injects LC_LOAD_DYLIB, embeds Frameworks/libXCLoomHotKernel.dylib,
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
            inject_runtime_dylibs: kernel_injection(rt_dylib.clone()),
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
        .contains("@executable_path/Frameworks/libXCLoomHotKernel.dylib"));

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

    // 4. The entitlements Apple's codesign signed into the executable survive the injection,
    //    which drops that signature: as Apple's codesign reads the .dev build back, it carries the
    //    App Group it was built with (where the policy keeps it) and nothing only the profile
    //    grants (HealthKit, the `TEAM.*` keychain wildcard). Ad hoc, so `codesign -d` shows the
    //    entitlements (it hides them under a self-signed certificate).
    let entitled_src = tmp.path().join("entitled/RealApp.app");
    fs::create_dir_all(entitled_src.parent().unwrap()).unwrap();
    clone_or_copy_entry(&app_dir, &entitled_src).unwrap();
    let group = strs(&["group.com.acme.realpreview.dev"]);
    let xcent = tmp.path().join("RealApp.entitlements");
    let mut built = Dictionary::new();
    built.insert(
        "application-identifier".into(),
        Value::String("TEAM445566.com.acme.realpreview".into()),
    );
    built.insert(
        "com.apple.security.application-groups".into(),
        group.clone(),
    );
    Value::Dictionary(built).write_xml_nosync(&xcent).unwrap();
    let st = Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-", "--entitlements"])
        .arg(&xcent)
        .arg(&entitled_src)
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    let granting = tmp.path().join("granting.mobileprovision");
    fs::write(
        &granting,
        build_device_profile(
            "TEAM445566",
            "TEAM445566.com.acme.realpreview.dev",
            &["00008140-000A1B2C3D4E5F60"],
            true,
            &[&leaf],
            &[
                ("com.apple.security.application-groups", group.clone()),
                ("com.apple.developer.healthkit", Value::Boolean(true)),
                ("keychain-access-groups", strs(&["TEAM445566.*"])),
            ],
        ),
    )
    .unwrap();
    for (policy, keeps_group) in [
        (EntitlementsPolicy::Verify, true),
        (EntitlementsPolicy::Auto, true),
        (EntitlementsPolicy::Strip, false),
    ] {
        let dst = tmp
            .path()
            .join(format!("entitled_{}/RealApp.app", policy.as_str()));
        prepare_side_by_side_app(
            &entitled_src,
            &dst,
            &SideBySideOptions {
                team_id: "TEAM445566".into(),
                badge_icons: false,
                profile_path: Some(granting.clone()),
                entitlements_policy: policy,
                inject_runtime_dylibs: kernel_injection(rt_dylib.clone()),
                ..SideBySideOptions::default()
            },
            Some(&SigningMaterial::AdHoc),
        )
        .unwrap();
        let shown = Command::new("/usr/bin/codesign")
            .args(["-d", "--entitlements", "-", "--xml"])
            .arg(&dst)
            .output()
            .unwrap();
        assert!(shown.status.success(), "{policy:?}");
        let at = shown
            .stdout
            .windows(5)
            .position(|w| w == b"<?xml")
            .unwrap_or_else(|| panic!("{policy:?}: {}", String::from_utf8_lossy(&shown.stderr)));
        let signed = Value::from_reader_xml(&shown.stdout[at..])
            .unwrap()
            .into_dictionary()
            .unwrap();
        assert_eq!(
            signed["application-identifier"],
            Value::String("TEAM445566.com.acme.realpreview.dev".into()),
            "{policy:?}"
        );
        assert_eq!(
            signed.get("com.apple.security.application-groups"),
            keeps_group.then_some(&group),
            "{policy:?}: {signed:?}"
        );
        assert!(
            !signed.contains_key("com.apple.developer.healthkit"),
            "{policy:?}: {signed:?}"
        );
        let mut xml = Vec::new();
        Value::Dictionary(signed).to_writer_xml(&mut xml).unwrap();
        assert!(
            !String::from_utf8_lossy(&xml).contains('*'),
            "{policy:?}: {}",
            String::from_utf8_lossy(&xml)
        );
    }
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

/// The kernel runtime dylib as `xcloom preview` injects it.
fn kernel_injection(source: PathBuf) -> Vec<RuntimeDylibInjection> {
    vec![RuntimeDylibInjection {
        source,
        bundle_filename: "libXCLoomHotKernel.dylib".to_string(),
    }]
}

/// Build a minimal 64-bit Mach-O binary (`MH_EXECUTE` or `MH_DYLIB`) with an optional
/// `LC_BUILD_VERSION` (or legacy `LC_VERSION_MIN_IPHONEOS`), optional `LC_LOAD_DYLIB`, and
/// configurable free headerpad (in bytes) before `__text` (`text_off`).
fn synth_platform_macho64(
    cputype: u32,
    filetype: u32,
    build_platform: Option<u32>,
    legacy_version_min_iphoneos: bool,
    load_dylib: Option<&str>,
    tight_headerpad: bool,
) -> Vec<u8> {
    let mut cmds: Vec<u8> = Vec::new();
    let mut ncmds = 0u32;

    // Reserve LC_SEGMENT_64 (__TEXT, 152 bytes) + LC_SEGMENT_64 (__LINKEDIT, 72 bytes) first,
    // filled in after we know exact sizeofcmds and text_off.
    let mut extra_cmds: Vec<u8> = Vec::new();
    if let Some(plat) = build_platform {
        extra_cmds.extend_from_slice(&0x32u32.to_le_bytes()); // LC_BUILD_VERSION
        extra_cmds.extend_from_slice(&24u32.to_le_bytes());
        extra_cmds.extend_from_slice(&plat.to_le_bytes());
        extra_cmds.extend_from_slice(&(17u32 << 16).to_le_bytes()); // minos 17.0
        extra_cmds.extend_from_slice(&(17u32 << 16).to_le_bytes()); // sdk 17.0
        extra_cmds.extend_from_slice(&0u32.to_le_bytes()); // ntools
        ncmds += 1;
    }
    if legacy_version_min_iphoneos {
        extra_cmds.extend_from_slice(&0x25u32.to_le_bytes()); // LC_VERSION_MIN_IPHONEOS
        extra_cmds.extend_from_slice(&16u32.to_le_bytes());
        extra_cmds.extend_from_slice(&(12u32 << 16).to_le_bytes());
        extra_cmds.extend_from_slice(&(12u32 << 16).to_le_bytes());
        ncmds += 1;
    }
    if let Some(dylib) = load_dylib {
        let raw_len = 24 + dylib.len() + 1;
        let cmdsize = (raw_len + 7) & !7;
        let mut c = vec![0u8; cmdsize];
        c[0..4].copy_from_slice(&0x0cu32.to_le_bytes()); // LC_LOAD_DYLIB
        c[4..8].copy_from_slice(&(cmdsize as u32).to_le_bytes());
        c[8..12].copy_from_slice(&24u32.to_le_bytes());
        c[12..16].copy_from_slice(&2u32.to_le_bytes());
        c[16..20].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        c[20..24].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        c[24..24 + dylib.len()].copy_from_slice(dylib.as_bytes());
        extra_cmds.extend_from_slice(&c);
        ncmds += 1;
    }

    ncmds += 2; // __TEXT + __LINKEDIT
    let sizeofcmds = 152 + 72 + extra_cmds.len();
    // When `tight_headerpad` is true, leave only 16 bytes for LC_CODE_SIGNATURE (not enough for
    // LC_LOAD_DYLIB injection into this binary directly — reproducing Xcode ENABLE_DEBUG_DYLIB stub).
    let text_off = if tight_headerpad {
        32 + sizeofcmds + 16
    } else {
        0x1000
    };
    let mut bin = vec![0u8; 0x8000];
    bin[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    bin[4..8].copy_from_slice(&cputype.to_le_bytes());
    bin[12..16].copy_from_slice(&filetype.to_le_bytes());
    bin[16..20].copy_from_slice(&ncmds.to_le_bytes());
    bin[20..24].copy_from_slice(&(sizeofcmds as u32).to_le_bytes());
    bin[24..28].copy_from_slice(&0x0020_0085u32.to_le_bytes());

    // __TEXT
    let mut seg_text = vec![0u8; 152];
    seg_text[0..4].copy_from_slice(&0x19u32.to_le_bytes());
    seg_text[4..8].copy_from_slice(&152u32.to_le_bytes());
    seg_text[8..14].copy_from_slice(b"__TEXT");
    seg_text[24..32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    seg_text[32..40].copy_from_slice(&0x4000u64.to_le_bytes());
    seg_text[48..56].copy_from_slice(&0x4000u64.to_le_bytes());
    seg_text[56..60].copy_from_slice(&5u32.to_le_bytes());
    seg_text[60..64].copy_from_slice(&5u32.to_le_bytes());
    seg_text[64..68].copy_from_slice(&1u32.to_le_bytes());
    seg_text[72..78].copy_from_slice(b"__text");
    seg_text[88..94].copy_from_slice(b"__TEXT");
    seg_text[104..112].copy_from_slice(&(0x1_0000_0000u64 + text_off as u64).to_le_bytes());
    seg_text[112..120].copy_from_slice(&4u64.to_le_bytes());
    seg_text[120..124].copy_from_slice(&(text_off as u32).to_le_bytes());
    seg_text[124..128].copy_from_slice(&2u32.to_le_bytes());
    seg_text[136..140].copy_from_slice(&0x8000_0400u32.to_le_bytes());
    cmds.extend_from_slice(&seg_text);

    // __LINKEDIT
    let mut seg_le = vec![0u8; 72];
    seg_le[0..4].copy_from_slice(&0x19u32.to_le_bytes());
    seg_le[4..8].copy_from_slice(&72u32.to_le_bytes());
    seg_le[8..18].copy_from_slice(b"__LINKEDIT");
    seg_le[24..32].copy_from_slice(&0x1_0000_4000u64.to_le_bytes());
    seg_le[32..40].copy_from_slice(&0x4000u64.to_le_bytes());
    seg_le[40..48].copy_from_slice(&0x4000u64.to_le_bytes());
    seg_le[48..56].copy_from_slice(&0x4000u64.to_le_bytes());
    seg_le[56..60].copy_from_slice(&1u32.to_le_bytes());
    seg_le[60..64].copy_from_slice(&1u32.to_le_bytes());
    cmds.extend_from_slice(&seg_le);

    cmds.extend_from_slice(&extra_cmds);
    bin[32..32 + cmds.len()].copy_from_slice(&cmds);
    bin[text_off..text_off + 4].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());
    bin
}

#[test]
fn prepare_side_by_side_injects_into_debug_dylib_companion_for_tight_stub_and_signs_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    let team = "TEAM998877";
    let mat = test_signing_material();
    let leaf = signing_leaf_certificate(mat).unwrap().to_vec();
    let devices = ["00008140-000A1B2C3D4E5F60"];
    let prof_path = tmp.path().join("dev.mobileprovision");
    fs::write(
        &prof_path,
        build_device_profile(
            team,
            &format!("{team}.com.acme.stub.dev"),
            &devices,
            true,
            &[&leaf],
            &[],
        ),
    )
    .unwrap();

    // Stub executable has tight headerpad (direct injection into stub would fail) and links
    // `@rpath/StubApp.debug.dylib`, while `StubApp.debug.dylib` holds the normal Mach-O payload.
    let stub_bin = synth_platform_macho64(
        0x0100_000c,
        2,
        Some(xcloom_core::macho::PLATFORM_IOS),
        false,
        Some("@rpath/StubApp.debug.dylib"),
        true,
    );
    assert!(
        xcloom_core::macho::inject_lc_load_dylib(
            &stub_bin,
            "@executable_path/Frameworks/libXCLoomHotKernel.dylib"
        )
        .is_err(),
        "tight stub must reject direct LC_LOAD_DYLIB injection"
    );
    let debug_dylib_bin = synth_platform_macho64(
        0x0100_000c,
        6,
        Some(xcloom_core::macho::PLATFORM_IOS),
        false,
        None,
        false,
    );

    let src_app = tmp.path().join("src/StubApp.app");
    fs::create_dir_all(&src_app).unwrap();
    fs::write(src_app.join("StubApp"), &stub_bin).unwrap();
    fs::write(src_app.join("StubApp.debug.dylib"), &debug_dylib_bin).unwrap();
    let mut plist = Dictionary::new();
    plist.insert("CFBundleExecutable".into(), Value::String("StubApp".into()));
    plist.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.stub".into()),
    );
    plist.insert("MinimumOSVersion".into(), Value::String("17.0".into()));
    write_plist_with_format(&src_app.join("Info.plist"), &plist, PlistFormat::Xml).unwrap();

    let rt_kernel = tmp.path().join("libXCLoomHotKernel.dylib");
    let rt_overlay = tmp.path().join("libXCLoomDevOverlay.dylib");
    fs::write(&rt_kernel, &debug_dylib_bin).unwrap();
    fs::write(&rt_overlay, &debug_dylib_bin).unwrap();

    let dst_app = tmp.path().join("out/StubApp.app");
    let opts = SideBySideOptions {
        team_id: team.into(),
        profile_path: Some(prof_path),
        badge_icons: false,
        inject_runtime_dylibs: vec![
            RuntimeDylibInjection {
                source: rt_kernel,
                bundle_filename: "libXCLoomHotKernel.dylib".into(),
            },
            RuntimeDylibInjection {
                source: rt_overlay,
                bundle_filename: "libXCLoomDevOverlay.dylib".into(),
            },
        ],
        ..SideBySideOptions::default()
    };
    let rep = prepare_side_by_side_app(&src_app, &dst_app, &opts, Some(mat)).unwrap();
    assert!(rep.injected_runtime_dylib);
    assert_eq!(
        rep.injected_runtime_dylib_names,
        vec![
            "libXCLoomHotKernel.dylib".to_string(),
            "libXCLoomDevOverlay.dylib".to_string(),
        ]
    );

    // Runtime dylibs were injected into StubApp.debug.dylib, leaving the tight stub untouched.
    let dbg_loads =
        xcloom_core::macho::parse_macho_dylib_loads(&dst_app.join("StubApp.debug.dylib")).unwrap();
    assert!(dbg_loads
        .iter()
        .any(|d| d.path == "@executable_path/Frameworks/libXCLoomHotKernel.dylib"));
    assert!(dbg_loads
        .iter()
        .any(|d| d.path == "@executable_path/Frameworks/libXCLoomDevOverlay.dylib"));
    let stub_loads = xcloom_core::macho::parse_macho_dylib_loads(&dst_app.join("StubApp")).unwrap();
    assert!(!stub_loads
        .iter()
        .any(|d| d.path.contains("libXCLoomHotKernel")));

    let gate = check_device_installability(&dst_app, Some(&leaf)).unwrap();
    assert!(gate.installable, "{}", gate.problem_lines().join("\n"));

    #[cfg(all(target_os = "macos", feature = "oracle-tests"))]
    assert_codesign_and_plutil_accept(&dst_app);

    // Idempotent second pass preserves signatures and dylib loads.
    let dst_app2 = tmp.path().join("out2/StubApp.app");
    prepare_side_by_side_app(&dst_app, &dst_app2, &opts, Some(mat)).unwrap();
    let gate2 = check_device_installability(&dst_app2, Some(&leaf)).unwrap();
    assert!(gate2.installable, "{}", gate2.problem_lines().join("\n"));
}

#[test]
fn check_device_installability_rejects_simulator_binaries_and_accepts_device_ios() {
    let tmp = tempfile::tempdir().unwrap();
    let team = "TEAM776655";
    let mat = test_signing_material();
    let leaf = signing_leaf_certificate(mat).unwrap().to_vec();
    let devices = ["00008140-000A1B2C3D4E5F60"];
    let prof_path = tmp.path().join("dev.mobileprovision");
    fs::write(
        &prof_path,
        build_device_profile(
            team,
            &format!("{team}.com.acme.plat.*"),
            &devices,
            true,
            &[&leaf],
            &[],
        ),
    )
    .unwrap();

    let make_app = |sub: &str, root_bin: &[u8], dbg_bin: Option<&[u8]>, ext_bin: Option<&[u8]>| {
        let app = tmp.path().join(sub).join("Plat.app");
        fs::create_dir_all(&app).unwrap();
        fs::write(app.join("Plat"), root_bin).unwrap();
        if let Some(dbg) = dbg_bin {
            fs::write(app.join("Plat.debug.dylib"), dbg).unwrap();
        }
        let mut p = Dictionary::new();
        p.insert("CFBundleExecutable".into(), Value::String("Plat".into()));
        p.insert(
            "CFBundleIdentifier".into(),
            Value::String("com.acme.plat.app".into()),
        );
        p.insert("MinimumOSVersion".into(), Value::String("17.0".into()));
        write_plist_with_format(&app.join("Info.plist"), &p, PlistFormat::Xml).unwrap();

        if let Some(ext) = ext_bin {
            let ext_dir = app.join("PlugIns/Widget.appex");
            fs::create_dir_all(&ext_dir).unwrap();
            fs::write(ext_dir.join("Widget"), ext).unwrap();
            let mut ep = Dictionary::new();
            ep.insert("CFBundleExecutable".into(), Value::String("Widget".into()));
            ep.insert(
                "CFBundleIdentifier".into(),
                Value::String("com.acme.plat.app.widget".into()),
            );
            write_plist_with_format(&ext_dir.join("Info.plist"), &ep, PlistFormat::Xml).unwrap();
        }
        app
    };

    let ios_bin = synth_platform_macho64(
        0x0100_000c,
        2,
        Some(xcloom_core::macho::PLATFORM_IOS),
        false,
        None,
        false,
    );
    let sim_bin = synth_platform_macho64(
        0x0100_000c,
        2,
        Some(xcloom_core::macho::PLATFORM_IOSSIMULATOR),
        false,
        None,
        false,
    );
    let legacy_x86_sim = synth_platform_macho64(0x0100_0007, 2, None, true, None, false);
    let ios_stub = synth_platform_macho64(
        0x0100_000c,
        2,
        Some(xcloom_core::macho::PLATFORM_IOS),
        false,
        Some("@rpath/Plat.debug.dylib"),
        false,
    );
    let sim_dbg_dylib = synth_platform_macho64(
        0x0100_000c,
        6,
        Some(xcloom_core::macho::PLATFORM_IOSSIMULATOR),
        false,
        None,
        false,
    );
    let ios_rt_dylib = synth_platform_macho64(
        0x0100_000c,
        6,
        Some(xcloom_core::macho::PLATFORM_IOS),
        false,
        None,
        false,
    );

    let base_opts = SideBySideOptions {
        team_id: team.into(),
        profile_path: Some(prof_path),
        badge_icons: false,
        ..SideBySideOptions::default()
    };

    // 1. PLATFORM_IOS root + PLATFORM_IOS nested .appex -> installable == true.
    let src_ios = make_app("src_ios", &ios_bin, None, Some(&ios_bin));
    let dst_ios = tmp.path().join("dst_ios/Plat.app");
    prepare_side_by_side_app(&src_ios, &dst_ios, &base_opts, Some(mat)).unwrap();
    let gate_ios = check_device_installability(&dst_ios, Some(&leaf)).unwrap();
    assert!(
        gate_ios.installable,
        "PLATFORM_IOS bundle must be installable: {}",
        gate_ios.problem_lines().join("\n")
    );
    assert!(check_app_tree_device_platform(&dst_ios).unwrap().is_empty());

    // 2. PLATFORM_IOSSIMULATOR root -> installable == false even with valid cert & profile.
    let src_sim = make_app("src_sim", &sim_bin, None, None);
    let dst_sim = tmp.path().join("dst_sim/Plat.app");
    prepare_side_by_side_app(&src_sim, &dst_sim, &base_opts, Some(mat)).unwrap();
    let gate_sim = check_device_installability(&dst_sim, Some(&leaf)).unwrap();
    assert!(!gate_sim.installable);
    let lines = gate_sim.problem_lines().join("\n");
    assert!(
        lines.contains("ios-simulator") && lines.contains("platform=7"),
        "{lines}"
    );
    assert!(!check_app_tree_device_platform(&dst_sim).unwrap().is_empty());

    // 3. Refuses injecting PLATFORM_IOS runtime dylib into PLATFORM_IOSSIMULATOR bundle (root or nested .appex).
    let rt_path = tmp.path().join("libXCLoomHotKernel.dylib");
    fs::write(&rt_path, &ios_rt_dylib).unwrap();
    let mix_err = prepare_side_by_side_app(
        &src_sim,
        &tmp.path().join("dst_mix/Plat.app"),
        &SideBySideOptions {
            inject_runtime_dylibs: kernel_injection(rt_path.clone()),
            ..base_opts.clone()
        },
        Some(mat),
    )
    .expect_err("mixing PLATFORM_IOSSIMULATOR .app with PLATFORM_IOS dylib must fail closed");
    assert!(format!("{mix_err:#}").contains("simulator"), "{mix_err:#}");

    // 4. PLATFORM_IOSSIMULATOR in .debug.dylib companion -> installable == false.
    let src_dbg_sim = make_app("src_dbg_sim", &ios_stub, Some(&sim_dbg_dylib), None);
    let dst_dbg_sim = tmp.path().join("dst_dbg_sim/Plat.app");
    prepare_side_by_side_app(&src_dbg_sim, &dst_dbg_sim, &base_opts, Some(mat)).unwrap();
    let gate_dbg = check_device_installability(&dst_dbg_sim, Some(&leaf)).unwrap();
    assert!(!gate_dbg.installable);
    assert!(
        gate_dbg
            .problem_lines()
            .join("\n")
            .contains("Plat.debug.dylib"),
        "{:?}",
        gate_dbg.problem_lines()
    );

    // 5. PLATFORM_IOSSIMULATOR in nested .appex -> installable == false AND refused on runtime injection.
    let src_ext_sim = make_app("src_ext_sim", &ios_bin, None, Some(&sim_bin));
    let ext_mix_err = prepare_side_by_side_app(
        &src_ext_sim,
        &tmp.path().join("dst_ext_mix/Plat.app"),
        &SideBySideOptions {
            inject_runtime_dylibs: kernel_injection(rt_path),
            ..base_opts.clone()
        },
        Some(mat),
    )
    .expect_err("injecting device runtime when nested .appex is simulator must fail closed");
    assert!(
        format!("{ext_mix_err:#}").contains("PlugIns/Widget.appex"),
        "{ext_mix_err:#}"
    );
    let dst_ext_sim = tmp.path().join("dst_ext_sim/Plat.app");
    prepare_side_by_side_app(&src_ext_sim, &dst_ext_sim, &base_opts, Some(mat)).unwrap();
    let gate_ext = check_device_installability(&dst_ext_sim, Some(&leaf)).unwrap();
    assert!(!gate_ext.installable);
    assert!(
        gate_ext
            .problem_lines()
            .join("\n")
            .contains("PlugIns/Widget.appex"),
        "{:?}",
        gate_ext.problem_lines()
    );

    // 6. Legacy LC_VERSION_MIN_IPHONEOS on x86_64 -> installable == false.
    let src_legacy = make_app("src_legacy", &legacy_x86_sim, None, None);
    let dst_legacy = tmp.path().join("dst_legacy/Plat.app");
    prepare_side_by_side_app(&src_legacy, &dst_legacy, &base_opts, Some(mat)).unwrap();
    let gate_legacy = check_device_installability(&dst_legacy, Some(&leaf)).unwrap();
    assert!(!gate_legacy.installable);
    assert!(
        gate_legacy.problem_lines().join("\n").contains("x86_64"),
        "{:?}",
        gate_legacy.problem_lines()
    );

    // 7. Mixed-slice FAT binary (arm64 PLATFORM_IOS + x86_64 PLATFORM_IOSSIMULATOR) -> installable == false.
    let sim_x86_bin = synth_platform_macho64(
        0x0100_0007,
        2,
        Some(xcloom_core::macho::PLATFORM_IOSSIMULATOR),
        false,
        None,
        false,
    );
    let mut fat = Vec::new();
    let slice0_off: u32 = 0x1000;
    let slice1_off: u32 = slice0_off + ((ios_bin.len() as u32 + 0xfff) & !0xfff);
    fat.extend_from_slice(&0xcafe_babeu32.to_be_bytes());
    fat.extend_from_slice(&2u32.to_be_bytes());
    // arch 0: arm64 (PLATFORM_IOS)
    fat.extend_from_slice(&0x0100_000cu32.to_be_bytes());
    fat.extend_from_slice(&0u32.to_be_bytes());
    fat.extend_from_slice(&slice0_off.to_be_bytes());
    fat.extend_from_slice(&(ios_bin.len() as u32).to_be_bytes());
    fat.extend_from_slice(&12u32.to_be_bytes());
    // arch 1: x86_64 (PLATFORM_IOSSIMULATOR)
    fat.extend_from_slice(&0x0100_0007u32.to_be_bytes());
    fat.extend_from_slice(&3u32.to_be_bytes());
    fat.extend_from_slice(&slice1_off.to_be_bytes());
    fat.extend_from_slice(&(sim_x86_bin.len() as u32).to_be_bytes());
    fat.extend_from_slice(&12u32.to_be_bytes());
    fat.resize(slice0_off as usize, 0);
    fat.extend_from_slice(&ios_bin);
    fat.resize(slice1_off as usize, 0);
    fat.extend_from_slice(&sim_x86_bin);
    let src_fat = make_app("src_fat", &fat, None, None);
    let fat_problems = check_app_tree_device_platform(&src_fat).unwrap();
    assert!(
        fat_problems
            .iter()
            .any(|p| p.contains("ios-simulator") && p.contains("platform=7")),
        "mixed-slice FAT with simulator slice must fail closed: {fat_problems:?}"
    );

    // 8. tvOS simulator (8), watchOS simulator (9), xrOS/visionOS simulator (12) -> fail closed.
    for (label, plat_id) in [
        ("tvos_sim", xcloom_core::macho::PLATFORM_TVOSSIMULATOR),
        ("watchos_sim", xcloom_core::macho::PLATFORM_WATCHOSSIMULATOR),
        ("xros_sim", xcloom_core::macho::PLATFORM_XROSSIMULATOR),
    ] {
        let bin = synth_platform_macho64(0x0100_000c, 2, Some(plat_id), false, None, false);
        let src = make_app(label, &bin, None, None);
        let problems = check_app_tree_device_platform(&src).unwrap();
        assert!(
            problems
                .iter()
                .any(|p| p.contains(&format!("platform={plat_id}"))),
            "{label} (platform={plat_id}) must fail closed: {problems:?}"
        );
    }

    // 9. Legacy 32-bit i386 slice with LC_VERSION_MIN_IPHONEOS -> fail closed.
    let mut legacy_i386 = vec![0u8; 0x1000];
    legacy_i386[0..4].copy_from_slice(&0xfeed_faceu32.to_le_bytes()); // MH_MAGIC (32-bit)
    legacy_i386[4..8].copy_from_slice(&7u32.to_le_bytes()); // CPU_TYPE_I386
    legacy_i386[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    legacy_i386[16..20].copy_from_slice(&1u32.to_le_bytes()); // ncmds = 1
    legacy_i386[20..24].copy_from_slice(&16u32.to_le_bytes()); // sizeofcmds = 16
    let off = 28usize; // 32-bit mach_header size
    legacy_i386[off..off + 4].copy_from_slice(&0x25u32.to_le_bytes()); // LC_VERSION_MIN_IPHONEOS
    legacy_i386[off + 4..off + 8].copy_from_slice(&16u32.to_le_bytes());
    legacy_i386[off + 8..off + 12].copy_from_slice(&0x000b_0000u32.to_le_bytes());
    let src_i386 = make_app("src_i386", &legacy_i386, None, None);
    let i386_problems = check_app_tree_device_platform(&src_i386).unwrap();
    assert!(
        i386_problems.iter().any(|p| p.contains("i386")),
        "legacy i386 LC_VERSION_MIN_IPHONEOS must fail closed: {i386_problems:?}"
    );

    // 10. PLATFORM_MACOS (arm64 and x86_64) non-regression -> NOT flagged as simulator.
    for (label, cputype) in [
        ("macos_arm64", 0x0100_000cu32),
        ("macos_x86", 0x0100_0007u32),
    ] {
        let bin = synth_platform_macho64(
            cputype,
            2,
            Some(xcloom_core::macho::PLATFORM_MACOS),
            false,
            None,
            false,
        );
        let src = make_app(label, &bin, None, None);
        let problems = check_app_tree_device_platform(&src).unwrap();
        assert!(
            problems.is_empty(),
            "{label} PLATFORM_MACOS must not be flagged as simulator: {problems:?}"
        );
    }

    // 11. Corrupt non-Mach-O main executable -> recorded as explicit problem (not silently skipped).
    let src_corrupt = make_app("src_corrupt", b"not-a-valid-macho-header", None, None);
    let corrupt_problems = check_app_tree_device_platform(&src_corrupt).unwrap();
    assert!(
        corrupt_problems
            .iter()
            .any(|p| p.contains("could not be parsed as Mach-O")),
        "corrupt main executable must fail closed instead of silently skipping: {corrupt_problems:?}"
    );

    // 12. Linked `<Exec>.debug.dylib` missing -> explicit problem (fail closed, never silent SingleBinary).
    let src_missing_dbg = make_app("src_missing_dbg", &ios_stub, None, None);
    let missing_dbg_problems = check_app_tree_device_platform(&src_missing_dbg).unwrap();
    assert!(
        missing_dbg_problems
            .iter()
            .any(|p| p.contains("Plat.debug.dylib") && p.contains("missing")),
        "missing linked debug dylib companion must fail closed: {missing_dbg_problems:?}"
    );

    // 13. XcloomTwoLayer: simulator Gen-0 code dylib fails closed even when launch stub targets PLATFORM_IOS.
    let two_sim_app = tmp.path().join("src_two_sim/TwoPlat.app");
    fs::create_dir_all(two_sim_app.join("Frameworks")).unwrap();
    fs::write(two_sim_app.join("TwoPlat"), &ios_bin).unwrap();
    fs::write(
        two_sim_app.join("Frameworks/libXCLoomAppCode.dylib"),
        &sim_dbg_dylib,
    )
    .unwrap();
    let mut two_plist = Dictionary::new();
    two_plist.insert("CFBundleExecutable".into(), Value::String("TwoPlat".into()));
    two_plist.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.plat.two".into()),
    );
    two_plist.insert("MinimumOSVersion".into(), Value::String("17.0".into()));
    two_plist.insert(
        xcloom_core::macho::XCLOOM_CODE_DYLIB_REL_PATH_PLIST_KEY.into(),
        Value::String("Frameworks/libXCLoomAppCode.dylib".into()),
    );
    write_plist_with_format(
        &two_sim_app.join("Info.plist"),
        &two_plist,
        PlistFormat::Xml,
    )
    .unwrap();
    let two_sim_problems = check_app_tree_device_platform(&two_sim_app).unwrap();
    assert!(
        two_sim_problems
            .iter()
            .any(|p| p.contains("libXCLoomAppCode.dylib") && p.contains("ios-simulator")),
        "simulator two-layer code dylib must fail device platform check: {two_sim_problems:?}"
    );

    // 14. Corrupt Info.plist reports a plist parse error rather than mislabeling as Mach-O.
    let bad_plist_app = tmp.path().join("src_bad_plist/BadPlist.app");
    fs::create_dir_all(&bad_plist_app).unwrap();
    fs::write(bad_plist_app.join("BadPlist"), &ios_bin).unwrap();
    fs::write(bad_plist_app.join("Info.plist"), b"<<<not valid plist>>>").unwrap();
    let bad_plist_problems = check_app_tree_device_platform(&bad_plist_app).unwrap();
    assert!(
        bad_plist_problems
            .iter()
            .any(|p| p.contains("Info.plist") && !p.contains("could not be parsed as Mach-O")),
        "corrupt Info.plist must report plist error, not Mach-O error: {bad_plist_problems:?}"
    );
}

fn encode_test_cgbi_rgba_png(w: u32, h: u32) -> Vec<u8> {
    use flate2::write::DeflateEncoder;

    let write_chunk = |out: &mut Vec<u8>, ctype: &[u8; 4], data: &[u8]| {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        let start = out.len();
        out.extend_from_slice(ctype);
        out.extend_from_slice(data);
        let crc = crc32fast::hash(&out[start..]);
        out.extend_from_slice(&crc.to_be_bytes());
    };

    // Premultiplied BGRA scanlines matching logical RGBA [200, 100, 50, 128].
    let mut row = Vec::with_capacity(1 + (w as usize) * 4);
    row.push(0);
    row.extend_from_slice(&[25u8, 50, 100, 128].repeat(w as usize));
    let scanlines = row.repeat(h as usize);
    let mid = scanlines.len() / 2;

    let mut out = Vec::new();
    out.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    write_chunk(&mut out, b"CgBI", &[0x30, 0x00, 0x20, 0x02]);
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    write_chunk(&mut out, b"IHDR", &ihdr);
    write_chunk(&mut out, b"iDOT", &[0u8; 28]);
    for part in [&scanlines[..mid], &scanlines[mid..]] {
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(part).unwrap();
        let raw_deflate = enc.finish().unwrap();
        write_chunk(&mut out, b"IDAT", &raw_deflate);
    }
    write_chunk(&mut out, b"IEND", &[]);
    out
}

#[test]
fn characterization_side_by_side_vs_in_place_rewrites_and_two_layer_plist_keys() {
    let tmp = tempfile::tempdir().unwrap();
    let ios_exec = synth_platform_macho64(
        0x0100_000c,
        2,
        Some(xcloom_core::macho::PLATFORM_IOS),
        false,
        None,
        false,
    );
    let ios_dylib = synth_platform_macho64(
        0x0100_000c,
        6,
        Some(xcloom_core::macho::PLATFORM_IOS),
        false,
        None,
        false,
    );

    let watch_exec = synth_platform_macho64(
        0x0100_000c,
        2,
        Some(xcloom_core::macho::PLATFORM_WATCHOS),
        false,
        None,
        false,
    );

    let src_app = tmp.path().join("src/TwoLayer.app");
    fs::create_dir_all(src_app.join("Frameworks")).unwrap();
    fs::create_dir_all(src_app.join("PlugIns/Widget.appex")).unwrap();
    fs::create_dir_all(src_app.join("AppClips/Clip.app")).unwrap();
    fs::create_dir_all(src_app.join("Watch/WatchApp.app/PlugIns/WatchExt.appex")).unwrap();

    fs::write(src_app.join("TwoLayer"), &ios_exec).unwrap();
    fs::write(
        src_app.join("Frameworks/libXCLoomAppCode.dylib"),
        &ios_dylib,
    )
    .unwrap();
    fs::write(src_app.join("PlugIns/Widget.appex/Widget"), &ios_exec).unwrap();
    fs::write(src_app.join("AppClips/Clip.app/Clip"), &ios_exec).unwrap();
    fs::write(src_app.join("Watch/WatchApp.app/WatchApp"), &watch_exec).unwrap();
    fs::write(
        src_app.join("Watch/WatchApp.app/PlugIns/WatchExt.appex/WatchExt"),
        &watch_exec,
    )
    .unwrap();

    let mut url_type = Dictionary::new();
    url_type.insert(
        "CFBundleURLSchemes".into(),
        strs(&["twolayer", "fb1234567890"]),
    );
    let mut root_plist = Dictionary::new();
    root_plist.insert(
        "CFBundleExecutable".into(),
        Value::String("TwoLayer".into()),
    );
    root_plist.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.twolayer".into()),
    );
    root_plist.insert(
        "CFBundleDisplayName".into(),
        Value::String("TwoLayer".into()),
    );
    root_plist.insert("CFBundleName".into(), Value::String("TwoLayer".into()));
    root_plist.insert("MinimumOSVersion".into(), Value::String("17.0".into()));
    root_plist.insert(
        "CFBundleURLTypes".into(),
        Value::Array(vec![Value::Dictionary(url_type)]),
    );
    root_plist.insert(
        xcloom_core::macho::XCLOOM_CODE_DYLIB_REL_PATH_PLIST_KEY.into(),
        Value::String("Frameworks/libXCLoomAppCode.dylib".into()),
    );
    write_plist_with_format(&src_app.join("Info.plist"), &root_plist, PlistFormat::Xml).unwrap();

    let write_nested_plist = |dir: &Path, exe: &str, bid: &str, extra: &[(&str, &str)]| {
        let mut d = Dictionary::new();
        d.insert("CFBundleExecutable".into(), Value::String(exe.into()));
        d.insert("CFBundleIdentifier".into(), Value::String(bid.into()));
        for &(k, v) in extra {
            d.insert(k.into(), Value::String(v.into()));
        }
        write_plist_with_format(&dir.join("Info.plist"), &d, PlistFormat::Binary).unwrap();
    };
    write_nested_plist(
        &src_app.join("PlugIns/Widget.appex"),
        "Widget",
        "com.acme.twolayer.widget",
        &[],
    );
    write_nested_plist(
        &src_app.join("AppClips/Clip.app"),
        "Clip",
        "com.acme.twolayer.clip",
        &[],
    );
    write_nested_plist(
        &src_app.join("Watch/WatchApp.app"),
        "WatchApp",
        "com.acme.twolayer.watch",
        &[("WKCompanionAppBundleIdentifier", "com.acme.twolayer")],
    );
    write_nested_plist(
        &src_app.join("Watch/WatchApp.app/PlugIns/WatchExt.appex"),
        "WatchExt",
        "com.acme.twolayer.watch.ext",
        &[("WKAppBundleIdentifier", "com.acme.twolayer.watch")],
    );

    let src_before = snapshot_dir_bytes(&src_app);

    let rt_kernel = tmp.path().join("libXCLoomHotKernel.dylib");
    let rt_overlay = tmp.path().join("libXCLoomDevOverlay.dylib");
    fs::write(&rt_kernel, &ios_dylib).unwrap();
    fs::write(&rt_overlay, &ios_dylib).unwrap();

    let claim = "pcl_0123456789abcdef0123456789abcdef";
    let pairing = BTreeMap::from([
        (
            PLIST_KEY_RELAY_URL.to_string(),
            "https://relay.example.com".to_string(),
        ),
        (PLIST_KEY_PAIR_CLAIM_ID.to_string(), claim.to_string()),
        ("XCLoomHostPubkey".to_string(), "04deadbeef".to_string()),
    ]);

    // 1. Side-by-side mode rewrites bundle IDs, display name, URL schemes, preserves two-layer
    //    Info.plist keys, injects both runtime dylibs into the thin launch stub, and signs cleanly.
    let sbs_dst = tmp.path().join("out_sbs/TwoLayer.app");
    let mut sbs_opts = SideBySideOptions {
        team_id: "TEAM123456".into(),
        badge_icons: false,
        tunnel_pairing_plist: pairing.clone(),
        register_url_schemes: vec!["xcloom".into()],
        inject_runtime_dylibs: vec![
            RuntimeDylibInjection {
                source: rt_kernel.clone(),
                bundle_filename: "libXCLoomHotKernel.dylib".into(),
            },
            RuntimeDylibInjection {
                source: rt_overlay.clone(),
                bundle_filename: "libXCLoomDevOverlay.dylib".into(),
            },
        ],
        stripped_entitlements: vec!["main app: aps-environment".into()],
        ..SideBySideOptions::default()
    };
    install_mode::PreviewPackaging {
        install_mode: install_mode::InstallMode::SideBySide,
        no_badge: false,
        overlay_files: Vec::new(),
        stripped_entitlements: sbs_opts.stripped_entitlements.clone(),
    }
    .apply(&mut sbs_opts);

    let sbs_rep =
        prepare_side_by_side_app(&src_app, &sbs_dst, &sbs_opts, Some(&SigningMaterial::AdHoc))
            .unwrap();
    assert_eq!(sbs_rep.original_bundle_id, "com.acme.twolayer");
    assert_eq!(sbs_rep.bundle_id, "com.acme.twolayer.dev");
    assert_eq!(sbs_rep.display_name, "TwoLayer Dev");
    assert_eq!(sbs_rep.url_schemes, vec!["dev-twolayer", "fb1234567890"]);
    assert_eq!(sbs_rep.preserved_url_schemes, vec!["fb1234567890"]);
    assert!(sbs_rep.injected_runtime_dylib);
    assert_eq!(
        sbs_rep.injected_runtime_dylib_names,
        vec!["libXCLoomHotKernel.dylib", "libXCLoomDevOverlay.dylib"]
    );
    assert_eq!(
        sbs_rep
            .nested_bundle_ids
            .get("PlugIns/Widget.appex")
            .map(String::as_str),
        Some("com.acme.twolayer.dev.widget")
    );
    assert_eq!(
        sbs_rep
            .nested_bundle_ids
            .get("AppClips/Clip.app")
            .map(String::as_str),
        Some("com.acme.twolayer.dev.clip")
    );
    assert_eq!(
        sbs_rep
            .nested_bundle_ids
            .get("Watch/WatchApp.app")
            .map(String::as_str),
        Some("com.acme.twolayer.dev.watch")
    );
    assert_eq!(
        sbs_rep
            .nested_bundle_ids
            .get("Watch/WatchApp.app/PlugIns/WatchExt.appex")
            .map(String::as_str),
        Some("com.acme.twolayer.dev.watch.ext")
    );

    let (sbs_plist, sbs_fmt) = read_plist_preserving_format(&sbs_dst.join("Info.plist")).unwrap();
    assert_eq!(sbs_fmt, PlistFormat::Xml);
    assert_eq!(
        sbs_plist
            .get(xcloom_core::macho::XCLOOM_CODE_DYLIB_REL_PATH_PLIST_KEY)
            .and_then(Value::as_string),
        Some("Frameworks/libXCLoomAppCode.dylib")
    );
    assert_eq!(
        sbs_plist
            .get(PLIST_KEY_RELAY_URL)
            .and_then(Value::as_string),
        Some("https://relay.example.com")
    );
    assert_eq!(
        sbs_plist
            .get(PLIST_KEY_PAIR_CLAIM_ID)
            .and_then(Value::as_string),
        Some(claim)
    );
    assert_eq!(
        sbs_plist
            .get(install_mode::PLIST_KEY_STRIPPED_ENTITLEMENTS)
            .and_then(Value::as_array)
            .map(|a| a.len()),
        Some(1)
    );
    // Two-layer runtime injection targets the thin launch stub, leaving the code dylib untouched.
    let stub_loads =
        xcloom_core::macho::parse_macho_dylib_loads(&sbs_dst.join("TwoLayer")).unwrap();
    assert!(stub_loads
        .iter()
        .any(|d| d.path == "@executable_path/Frameworks/libXCLoomHotKernel.dylib"));
    assert!(stub_loads
        .iter()
        .any(|d| d.path == "@executable_path/Frameworks/libXCLoomDevOverlay.dylib"));
    let code_loads = xcloom_core::macho::parse_macho_dylib_loads(
        &sbs_dst.join("Frameworks/libXCLoomAppCode.dylib"),
    )
    .unwrap();
    assert!(!code_loads
        .iter()
        .any(|d| d.path.contains("libXCLoomHotKernel")));
    assert!(verify_signature_pure(&sbs_dst).unwrap().valid);

    // 2. In-place mode preserves original bundle IDs and URL schemes.
    let in_place_dst = tmp.path().join("out_inplace/TwoLayer.app");
    let mut in_place_opts = SideBySideOptions {
        team_id: "TEAM123456".into(),
        badge_icons: false,
        tunnel_pairing_plist: pairing,
        register_url_schemes: vec!["xcloom".into()],
        ..SideBySideOptions::default()
    };
    install_mode::PreviewPackaging {
        install_mode: install_mode::InstallMode::InPlace,
        no_badge: true,
        overlay_files: Vec::new(),
        stripped_entitlements: Vec::new(),
    }
    .apply(&mut in_place_opts);

    let in_place_rep = prepare_side_by_side_app(
        &src_app,
        &in_place_dst,
        &in_place_opts,
        Some(&SigningMaterial::AdHoc),
    )
    .unwrap();
    assert_eq!(in_place_rep.original_bundle_id, "com.acme.twolayer");
    assert_eq!(in_place_rep.bundle_id, "com.acme.twolayer");
    assert_eq!(in_place_rep.display_name, "TwoLayer");
    assert_eq!(in_place_rep.url_schemes, vec!["twolayer", "fb1234567890"]);
    assert_eq!(
        in_place_rep
            .nested_bundle_ids
            .get("PlugIns/Widget.appex")
            .map(String::as_str),
        Some("com.acme.twolayer.widget")
    );

    // Source bundle must never be mutated.
    assert_eq!(snapshot_dir_bytes(&src_app), src_before);
}

#[test]
fn characterization_cgbi_and_standard_png_badging_vs_no_badge() {
    let tmp = tempfile::tempdir().unwrap();
    let src_app = tmp.path().join("src/BadgeDemo.app");
    fs::create_dir_all(&src_app).unwrap();
    fs::write(src_app.join("BadgeDemo"), synth_test_macho_arm64()).unwrap();

    let std_png = make_rgba_png(24, 24, [20, 110, 210, 255]);
    let cgbi_png = encode_test_cgbi_rgba_png(24, 24);
    let non_icon_png = make_rgba_png(16, 16, [10, 20, 30, 255]);
    fs::write(src_app.join("AppIcon60x60@2x.png"), &std_png).unwrap();
    fs::write(src_app.join("AppIcon76x76@2x.png"), &cgbi_png).unwrap();
    fs::write(src_app.join("splash.png"), &non_icon_png).unwrap();

    let mut plist = Dictionary::new();
    plist.insert(
        "CFBundleExecutable".into(),
        Value::String("BadgeDemo".into()),
    );
    plist.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.badgedemo".into()),
    );
    plist.insert(
        "CFBundleDisplayName".into(),
        Value::String("BadgeDemo".into()),
    );
    write_plist_with_format(&src_app.join("Info.plist"), &plist, PlistFormat::Xml).unwrap();

    // 1. Default badging badges both standard PNG and Apple CgBI PNG, skips non-icon PNG, and is idempotent.
    let dst_badged = tmp.path().join("out_badged/BadgeDemo.app");
    let rep = prepare_side_by_side_app(
        &src_app,
        &dst_badged,
        &SideBySideOptions::default(),
        Some(&SigningMaterial::AdHoc),
    )
    .unwrap();
    assert_eq!(rep.badged_icons, 2);
    assert_eq!(rep.display_name, "BadgeDemo Dev");

    let out_std = fs::read(dst_badged.join("AppIcon60x60@2x.png")).unwrap();
    let out_cgbi = fs::read(dst_badged.join("AppIcon76x76@2x.png")).unwrap();
    assert!(xcloom_car::badge::has_badge_marker(&out_std, "DEV"));
    assert!(xcloom_car::badge::has_badge_marker(&out_cgbi, "DEV"));
    assert_ne!(&out_cgbi[12..16], b"CgBI");
    assert_eq!(
        fs::read(dst_badged.join("splash.png")).unwrap(),
        non_icon_png
    );

    let dst_badged2 = tmp.path().join("out_badged2/BadgeDemo.app");
    let rep2 = prepare_side_by_side_app(
        &dst_badged,
        &dst_badged2,
        &SideBySideOptions::default(),
        Some(&SigningMaterial::AdHoc),
    )
    .unwrap();
    assert_eq!(rep2.badged_icons, 2);
    assert_eq!(
        fs::read(dst_badged2.join("AppIcon60x60@2x.png")).unwrap(),
        out_std
    );
    assert_eq!(
        fs::read(dst_badged2.join("AppIcon76x76@2x.png")).unwrap(),
        out_cgbi
    );

    // 2. --no-badge leaves both standard and CgBI icons and display name untouched.
    let dst_nobadge = tmp.path().join("out_nobadge/BadgeDemo.app");
    let mut no_badge_opts = SideBySideOptions::default();
    install_mode::PreviewPackaging {
        install_mode: install_mode::InstallMode::SideBySide,
        no_badge: true,
        overlay_files: Vec::new(),
        stripped_entitlements: Vec::new(),
    }
    .apply(&mut no_badge_opts);
    let rep_nb = prepare_side_by_side_app(
        &src_app,
        &dst_nobadge,
        &no_badge_opts,
        Some(&SigningMaterial::AdHoc),
    )
    .unwrap();
    assert_eq!(rep_nb.badged_icons, 0);
    assert_eq!(rep_nb.display_name, "BadgeDemo");
    assert_eq!(
        fs::read(dst_nobadge.join("AppIcon60x60@2x.png")).unwrap(),
        std_png
    );
    assert_eq!(
        fs::read(dst_nobadge.join("AppIcon76x76@2x.png")).unwrap(),
        cgbi_png
    );
}

#[test]
fn characterization_overlay_files_and_headerpad_errors_never_mutate_source() {
    let tmp = tempfile::tempdir().unwrap();
    let src_app = tmp.path().join("src/OverlayApp.app");
    fs::create_dir_all(src_app.join("Config")).unwrap();

    // Tight-headerpad single binary (cannot fit a new LC_LOAD_DYLIB).
    let tight_exec = synth_platform_macho64(
        0x0100_000c,
        2,
        Some(xcloom_core::macho::PLATFORM_IOS),
        false,
        None,
        true,
    );
    let ios_rt = synth_platform_macho64(
        0x0100_000c,
        6,
        Some(xcloom_core::macho::PLATFORM_IOS),
        false,
        None,
        false,
    );
    fs::write(src_app.join("OverlayApp"), &tight_exec).unwrap();
    fs::write(src_app.join("Config/env.json"), br#"{"env":"prod"}"#).unwrap();

    let mut prod_google = Dictionary::new();
    prod_google.insert(
        "REVERSED_CLIENT_ID".into(),
        Value::String("com.googleusercontent.apps.111-prod".into()),
    );
    write_plist_with_format(
        &src_app.join("GoogleService-Info.plist"),
        &prod_google,
        PlistFormat::Xml,
    )
    .unwrap();

    let mut url_type = Dictionary::new();
    url_type.insert(
        "CFBundleURLSchemes".into(),
        strs(&["overlayapp", "com.googleusercontent.apps.111-prod"]),
    );
    let mut plist = Dictionary::new();
    plist.insert(
        "CFBundleExecutable".into(),
        Value::String("OverlayApp".into()),
    );
    plist.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.overlayapp".into()),
    );
    plist.insert("MinimumOSVersion".into(), Value::String("17.0".into()));
    plist.insert(
        "CFBundleURLTypes".into(),
        Value::Array(vec![Value::Dictionary(url_type)]),
    );
    write_plist_with_format(&src_app.join("Info.plist"), &plist, PlistFormat::Xml).unwrap();

    let src_before = snapshot_dir_bytes(&src_app);

    let dev_env = tmp.path().join("dev-env.json");
    fs::write(&dev_env, br#"{"env":"dev"}"#).unwrap();
    let dev_google_path = tmp.path().join("dev-GoogleService-Info.plist");
    let mut dev_google = Dictionary::new();
    dev_google.insert(
        "REVERSED_CLIENT_ID".into(),
        Value::String("com.googleusercontent.apps.222-dev".into()),
    );
    write_plist_with_format(&dev_google_path, &dev_google, PlistFormat::Xml).unwrap();

    // 1. Overlay files apply cleanly, sync Google URL scheme without shared-callback warning, and preserve source.
    let dst_ok = tmp.path().join("out_ok/OverlayApp.app");
    let rep = prepare_side_by_side_app(
        &src_app,
        &dst_ok,
        &SideBySideOptions {
            badge_icons: false,
            overlay_files: vec![
                overlay_files::OverlayFile {
                    dest: "Config/env.json".into(),
                    source: dev_env.clone(),
                },
                overlay_files::OverlayFile {
                    dest: "GoogleService-Info.plist".into(),
                    source: dev_google_path.clone(),
                },
            ],
            ..SideBySideOptions::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(
        fs::read(dst_ok.join("Config/env.json")).unwrap(),
        br#"{"env":"dev"}"#
    );
    assert_eq!(
        rep.url_schemes,
        vec!["dev-overlayapp", "com.googleusercontent.apps.222-dev"]
    );
    assert!(
        !rep.warnings
            .iter()
            .any(|w| w.contains("com.googleusercontent.apps.222-dev")),
        "overlaid Google scheme is not shared with prod app: {:?}",
        rep.warnings
    );
    let ov_rep = rep.overlay.expect("overlay report present");
    assert_eq!(
        ov_rep.replaced,
        vec!["Config/env.json", "GoogleService-Info.plist"]
    );
    assert_eq!(ov_rep.url_scheme_syncs.len(), 1);

    // 2. Duplicate / case-alias overlay destination fails closed without mutating source.
    let dup_err = prepare_side_by_side_app(
        &src_app,
        &tmp.path().join("out_dup/OverlayApp.app"),
        &SideBySideOptions {
            badge_icons: false,
            overlay_files: vec![
                overlay_files::OverlayFile {
                    dest: "Config/env.json".into(),
                    source: dev_env.clone(),
                },
                overlay_files::OverlayFile {
                    dest: "config/ENV.json".into(),
                    source: dev_env,
                },
            ],
            ..SideBySideOptions::default()
        },
        None,
    )
    .unwrap_err();
    assert!(format!("{dup_err:#}").contains("duplicates"), "{dup_err:#}");

    // 3. Tight-headerpad runtime injection fails cleanly without mutating source.
    let rt_path = tmp.path().join("libXCLoomHotKernel.dylib");
    fs::write(&rt_path, &ios_rt).unwrap();
    let pad_err = prepare_side_by_side_app(
        &src_app,
        &tmp.path().join("out_pad/OverlayApp.app"),
        &SideBySideOptions {
            badge_icons: false,
            inject_runtime_dylibs: kernel_injection(rt_path),
            ..SideBySideOptions::default()
        },
        None,
    )
    .unwrap_err();
    let pad_msg = format!("{pad_err:#}").to_ascii_lowercase();
    assert!(
        pad_msg.contains("header") || pad_msg.contains("space") || pad_msg.contains("load command"),
        "expected headerpad error, got: {pad_err:#}"
    );

    assert_eq!(snapshot_dir_bytes(&src_app), src_before);
}

#[test]
fn check_app_tree_device_platform_inspects_frameworks_dylibs_nested_appex_and_symlinks() {
    let tmp = tempfile::tempdir().unwrap();
    let ios_exec = synth_platform_macho64(
        0x0100_000c,
        2,
        Some(xcloom_core::macho::PLATFORM_IOS),
        false,
        None,
        false,
    );
    let ios_dylib = synth_platform_macho64(
        0x0100_000c,
        6,
        Some(xcloom_core::macho::PLATFORM_IOS),
        false,
        None,
        false,
    );
    let sim_dylib = synth_platform_macho64(
        0x0100_000c,
        6,
        Some(xcloom_core::macho::PLATFORM_IOSSIMULATOR),
        false,
        None,
        false,
    );
    let macos_dylib = synth_platform_macho64(
        0x0100_000c,
        6,
        Some(xcloom_core::macho::PLATFORM_MACOS),
        false,
        None,
        false,
    );

    let make_ios_app = |name: &str| {
        let app = tmp.path().join(name).join("FwApp.app");
        fs::create_dir_all(app.join("Frameworks")).unwrap();
        fs::write(app.join("FwApp"), &ios_exec).unwrap();
        let mut p = Dictionary::new();
        p.insert("CFBundleExecutable".into(), Value::String("FwApp".into()));
        p.insert(
            "CFBundleIdentifier".into(),
            Value::String("com.acme.fwapp".into()),
        );
        p.insert("MinimumOSVersion".into(), Value::String("17.0".into()));
        write_plist_with_format(&app.join("Info.plist"), &p, PlistFormat::Xml).unwrap();
        app
    };

    // 1. Positive: valid PLATFORM_IOS framework (with CFBundleExecutable), stem-fallback framework,
    //    and PLATFORM_IOS dylib in both main app and nested PlugIns/*.appex/Frameworks/ pass cleanly.
    let good_app = make_ios_app("good");
    let good_fw = good_app.join("Frameworks/GoodKit.framework");
    fs::create_dir_all(&good_fw).unwrap();
    fs::write(good_fw.join("GoodKitBin"), &ios_dylib).unwrap();
    let mut good_fw_plist = Dictionary::new();
    good_fw_plist.insert(
        "CFBundleExecutable".into(),
        Value::String("GoodKitBin".into()),
    );
    write_plist_with_format(
        &good_fw.join("Info.plist"),
        &good_fw_plist,
        PlistFormat::Xml,
    )
    .unwrap();

    let stem_fw = good_app.join("Frameworks/StemKit.framework");
    fs::create_dir_all(&stem_fw).unwrap();
    fs::write(stem_fw.join("StemKit"), &ios_dylib).unwrap();

    // Non-Mach-O stem file without Info.plist is ignored by stem fallback (not falsely flagged).
    let res_fw = good_app.join("Frameworks/ResourceOnly.framework");
    fs::create_dir_all(&res_fw).unwrap();
    fs::write(res_fw.join("ResourceOnly"), b"plain resource text").unwrap();

    fs::write(good_app.join("Frameworks/libGood.dylib"), &ios_dylib).unwrap();

    let good_ext = good_app.join("PlugIns/Widget.appex");
    fs::create_dir_all(good_ext.join("Frameworks")).unwrap();
    fs::write(good_ext.join("Widget"), &ios_exec).unwrap();
    fs::write(good_ext.join("Frameworks/libExtGood.dylib"), &ios_dylib).unwrap();
    let mut ext_p = Dictionary::new();
    ext_p.insert("CFBundleExecutable".into(), Value::String("Widget".into()));
    ext_p.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.fwapp.widget".into()),
    );
    write_plist_with_format(&good_ext.join("Info.plist"), &ext_p, PlistFormat::Xml).unwrap();

    let good_problems = check_app_tree_device_platform(&good_app).unwrap();
    assert!(
        good_problems.is_empty(),
        "valid PLATFORM_IOS frameworks/dylibs must pass: {good_problems:?}"
    );

    // 2. Negative: simulator framework binary inside Frameworks/BadSim.framework/BadSim fails.
    let sim_fw_app = make_ios_app("sim_fw");
    let bad_fw = sim_fw_app.join("Frameworks/BadSim.framework");
    fs::create_dir_all(&bad_fw).unwrap();
    fs::write(bad_fw.join("BadSim"), &sim_dylib).unwrap();
    let mut bad_fw_plist = Dictionary::new();
    bad_fw_plist.insert("CFBundleExecutable".into(), Value::String("BadSim".into()));
    write_plist_with_format(&bad_fw.join("Info.plist"), &bad_fw_plist, PlistFormat::Xml).unwrap();

    let sim_fw_problems = check_app_tree_device_platform(&sim_fw_app).unwrap();
    assert!(
        sim_fw_problems
            .iter()
            .any(|p| p.contains("Frameworks/BadSim.framework/BadSim")
                && p.contains("ios-simulator")
                && p.contains("platform=7")),
        "simulator framework must be rejected with exact path: {sim_fw_problems:?}"
    );

    // 3. Negative: simulator framework discovered via stem fallback (no Info.plist) also fails.
    let sim_stem_app = make_ios_app("sim_stem");
    let stem_bad = sim_stem_app.join("Frameworks/StemSim.framework");
    fs::create_dir_all(&stem_bad).unwrap();
    fs::write(stem_bad.join("StemSim"), &sim_dylib).unwrap();
    let stem_problems = check_app_tree_device_platform(&sim_stem_app).unwrap();
    assert!(
        stem_problems
            .iter()
            .any(|p| p.contains("Frameworks/StemSim.framework/StemSim") && p.contains("platform=7")),
        "stem-fallback simulator framework must be rejected: {stem_problems:?}"
    );

    // 4. Negative: simulator dylib Frameworks/libSim.dylib fails cleanly.
    let sim_dylib_app = make_ios_app("sim_dylib");
    fs::write(sim_dylib_app.join("Frameworks/libSim.dylib"), &sim_dylib).unwrap();
    let sim_dylib_problems = check_app_tree_device_platform(&sim_dylib_app).unwrap();
    assert!(
        sim_dylib_problems
            .iter()
            .any(|p| p.contains("Frameworks/libSim.dylib")
                && p.contains("ios-simulator")
                && p.contains("platform=7")),
        "simulator dylib must be rejected with exact path: {sim_dylib_problems:?}"
    );

    // 5. Negative: non-iOS-device slice (PLATFORM_MACOS) inside an iOS app's Frameworks/ fails.
    let mac_fw_app = make_ios_app("mac_fw");
    let mac_fw = mac_fw_app.join("Frameworks/MacOnly.framework");
    fs::create_dir_all(&mac_fw).unwrap();
    fs::write(mac_fw.join("MacOnly"), &macos_dylib).unwrap();
    let mac_problems = check_app_tree_device_platform(&mac_fw_app).unwrap();
    assert!(
        mac_problems
            .iter()
            .any(|p| p.contains("Frameworks/MacOnly.framework/MacOnly")
                && p.contains("macos")
                && p.contains("platform=1")),
        "non-iOS-device framework in iOS app must be rejected: {mac_problems:?}"
    );

    // 6. Negative: nested PlugIns/Widget.appex/Frameworks/libNestedSim.dylib fails with extension path.
    let ext_fw_app = make_ios_app("ext_fw");
    let ext_dir = ext_fw_app.join("PlugIns/Widget.appex");
    fs::create_dir_all(ext_dir.join("Frameworks")).unwrap();
    fs::write(ext_dir.join("Widget"), &ios_exec).unwrap();
    fs::write(ext_dir.join("Frameworks/libNestedSim.dylib"), &sim_dylib).unwrap();
    write_plist_with_format(&ext_dir.join("Info.plist"), &ext_p, PlistFormat::Xml).unwrap();
    let ext_fw_problems = check_app_tree_device_platform(&ext_fw_app).unwrap();
    assert!(
        ext_fw_problems
            .iter()
            .any(|p| p.contains("PlugIns/Widget.appex")
                && p.contains("Frameworks/libNestedSim.dylib")
                && p.contains("ios-simulator")),
        "nested appex simulator dylib must be rejected: {ext_fw_problems:?}"
    );

    // 7. Negative: prepare_side_by_side_app refuses injecting PLATFORM_IOS runtime when
    //    Frameworks/BadSim.framework/BadSim targets simulator.
    let rt_path = tmp.path().join("libXCLoomHotKernel.dylib");
    fs::write(&rt_path, &ios_dylib).unwrap();
    let inject_err = prepare_side_by_side_app(
        &sim_fw_app,
        &tmp.path().join("dst_sim_fw/FwApp.app"),
        &SideBySideOptions {
            badge_icons: false,
            inject_runtime_dylibs: kernel_injection(rt_path),
            ..SideBySideOptions::default()
        },
        None,
    )
    .expect_err("injecting iOS runtime into app with simulator framework must fail closed");
    assert!(
        format!("{inject_err:#}").contains("Frameworks/BadSim.framework/BadSim"),
        "{inject_err:#}"
    );

    // 8. Negative: CFBundleExecutable path traversal inside framework Info.plist fails closed.
    let trav_app = make_ios_app("trav");
    let trav_fw = trav_app.join("Frameworks/Evil.framework");
    fs::create_dir_all(&trav_fw).unwrap();
    let mut trav_p = Dictionary::new();
    trav_p.insert(
        "CFBundleExecutable".into(),
        Value::String("../../FwApp".into()),
    );
    write_plist_with_format(&trav_fw.join("Info.plist"), &trav_p, PlistFormat::Xml).unwrap();
    let trav_err = check_app_tree_device_platform(&trav_app)
        .expect_err("framework CFBundleExecutable path traversal must fail closed");
    assert!(
        format!("{trav_err:#}").contains("unsafe CFBundleExecutable"),
        "{trav_err:#}"
    );

    // 9. Negative: symlinked Frameworks/libSim.dylib fails closed on Unix.
    #[cfg(unix)]
    {
        let sym_app = make_ios_app("sym_fw");
        let outside = tmp.path().join("outside.dylib");
        fs::write(&outside, &ios_dylib).unwrap();
        std::os::unix::fs::symlink(&outside, sym_app.join("Frameworks/libLinked.dylib")).unwrap();
        let sym_err = check_app_tree_device_platform(&sym_app)
            .expect_err("symlinked Frameworks dylib must fail closed");
        assert!(format!("{sym_err:#}").contains("symlink"), "{sym_err:#}");
    }
}

#[test]
fn prepare_side_by_side_staging_rollback_leaves_no_partial_dst_and_preserves_existing_bundles() {
    let tmp = tempfile::tempdir().unwrap();
    let src_app = tmp.path().join("src/TightApp.app");
    fs::create_dir_all(&src_app).unwrap();
    let tight_exec = synth_platform_macho64(
        0x0100_000c,
        2,
        Some(xcloom_core::macho::PLATFORM_IOS),
        false,
        None,
        true,
    );
    let ios_rt = synth_platform_macho64(
        0x0100_000c,
        6,
        Some(xcloom_core::macho::PLATFORM_IOS),
        false,
        None,
        false,
    );
    fs::write(src_app.join("TightApp"), &tight_exec).unwrap();
    let mut plist = Dictionary::new();
    plist.insert(
        "CFBundleExecutable".into(),
        Value::String("TightApp".into()),
    );
    plist.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.tight".into()),
    );
    plist.insert("MinimumOSVersion".into(), Value::String("17.0".into()));
    write_plist_with_format(&src_app.join("Info.plist"), &plist, PlistFormat::Xml).unwrap();

    let src_before = snapshot_dir_bytes(&src_app);
    let rt_path = tmp.path().join("libXCLoomHotKernel.dylib");
    fs::write(&rt_path, &ios_rt).unwrap();
    let failing_opts = SideBySideOptions {
        badge_icons: false,
        inject_runtime_dylibs: kernel_injection(rt_path),
        ..SideBySideOptions::default()
    };

    // 1. Fresh destination: Stage 3 headerpad failure must NOT leave a partial dst_app or staging dir.
    let fresh_parent = tmp.path().join("fresh_out");
    let fresh_dst = fresh_parent.join("TightApp.app");
    assert!(prepare_side_by_side_app(&src_app, &fresh_dst, &failing_opts, None).is_err());
    assert!(
        !fresh_dst.exists(),
        "failed Stage 3 must not create partial dst_app"
    );
    if fresh_parent.exists() {
        let leftover: Vec<_> = fs::read_dir(&fresh_parent)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert!(
            leftover.is_empty(),
            "staging directory must be cleaned up on failure: {leftover:?}"
        );
    }

    // 2. Pre-existing destination: Stage 3 failure preserves prior dst_app byte-for-byte.
    let existing_parent = tmp.path().join("existing_out");
    let existing_dst = existing_parent.join("TightApp.app");
    fs::create_dir_all(&existing_dst).unwrap();
    fs::write(existing_dst.join("SENTINEL"), b"keep-me-intact").unwrap();
    let dst_before = snapshot_dir_bytes(&existing_dst);
    assert!(prepare_side_by_side_app(&src_app, &existing_dst, &failing_opts, None).is_err());
    assert_eq!(snapshot_dir_bytes(&existing_dst), dst_before);

    // 3. Same path (src_app == dst_app): Stage 3 failure leaves src_app byte-for-byte intact.
    assert!(prepare_side_by_side_app(&src_app, &src_app, &failing_opts, None).is_err());
    assert_eq!(snapshot_dir_bytes(&src_app), src_before);

    // 4. Destination nested inside src_app is rejected without mutating src_app.
    let nested_dst = src_app.join("NestedOut.app");
    let nest_err = prepare_side_by_side_app(
        &src_app,
        &nested_dst,
        &SideBySideOptions {
            badge_icons: false,
            ..SideBySideOptions::default()
        },
        None,
    )
    .expect_err("destination inside src_app must be rejected");
    assert!(
        format!("{nest_err:#}").contains("located inside source"),
        "{nest_err:#}"
    );
    assert_eq!(snapshot_dir_bytes(&src_app), src_before);

    // 5. BundleSnapshot::read fails closed on oversized Info.plist (> 4 MiB).
    let huge_app = tmp.path().join("huge/Huge.app");
    fs::create_dir_all(&huge_app).unwrap();
    fs::write(
        huge_app.join("Info.plist"),
        vec![b'A'; 4 * 1024 * 1024 + 64],
    )
    .unwrap();
    let huge_err = BundleSnapshot::read(&huge_app)
        .expect_err("oversized Info.plist must fail closed in BundleSnapshot::read");
    let huge_msg = format!("{huge_err:#}").to_ascii_lowercase();
    assert!(
        huge_msg.contains("limit") || huge_msg.contains("large") || huge_msg.contains("bytes"),
        "{huge_err:#}"
    );
}

#[test]
fn device_platform_guard_covers_macos_versioned_frameworks_versions_a_two_layer_fat_and_watch() {
    let tmp = tempfile::tempdir().unwrap();
    let ios_exec = synth_platform_macho64(
        0x0100_000c,
        2,
        Some(xcloom_core::macho::PLATFORM_IOS),
        false,
        None,
        false,
    );
    let ios_stub = synth_platform_macho64(
        0x0100_000c,
        2,
        Some(xcloom_core::macho::PLATFORM_IOS),
        false,
        Some("@rpath/DbgApp.debug.dylib"),
        false,
    );
    let macos_exec = synth_platform_macho64(
        0x0100_000c,
        2,
        Some(xcloom_core::macho::PLATFORM_MACOS),
        false,
        None,
        false,
    );
    let macos_dylib = synth_platform_macho64(
        0x0100_000c,
        6,
        Some(xcloom_core::macho::PLATFORM_MACOS),
        false,
        None,
        false,
    );
    let sim_dylib = synth_platform_macho64(
        0x0100_000c,
        6,
        Some(xcloom_core::macho::PLATFORM_IOSSIMULATOR),
        false,
        None,
        false,
    );
    let watch_exec = synth_platform_macho64(
        0x0100_000c,
        2,
        Some(xcloom_core::macho::PLATFORM_WATCHOS),
        false,
        None,
        false,
    );
    let watch_dylib = synth_platform_macho64(
        0x0100_000c,
        6,
        Some(xcloom_core::macho::PLATFORM_WATCHOS),
        false,
        None,
        false,
    );

    // 1. Standard macOS versioned framework (`Versions/Current -> A`, `Resources -> Versions/Current/Resources`,
    //    `MacKit -> Versions/Current/MacKit`, `Versions/A/Frameworks/libInner.dylib`) passes cleanly!
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let mac_app = tmp.path().join("mac/MacApp.app");
        fs::create_dir_all(mac_app.join("Contents/MacOS")).unwrap();
        fs::write(mac_app.join("Contents/MacOS/MacApp"), &macos_exec).unwrap();
        let mut mp = Dictionary::new();
        mp.insert("CFBundleExecutable".into(), Value::String("MacApp".into()));
        mp.insert(
            "CFBundleIdentifier".into(),
            Value::String("com.acme.macapp".into()),
        );
        write_plist_with_format(&mac_app.join("Contents/Info.plist"), &mp, PlistFormat::Xml)
            .unwrap();

        let fw = mac_app.join("Contents/Frameworks/MacKit.framework");
        let ver_a = fw.join("Versions/A");
        fs::create_dir_all(ver_a.join("Resources")).unwrap();
        fs::create_dir_all(ver_a.join("Frameworks")).unwrap();
        fs::write(ver_a.join("MacKit"), &macos_dylib).unwrap();
        fs::write(ver_a.join("Frameworks/libInner.dylib"), &macos_dylib).unwrap();
        let mut fwp = Dictionary::new();
        fwp.insert("CFBundleExecutable".into(), Value::String("MacKit".into()));
        write_plist_with_format(&ver_a.join("Resources/Info.plist"), &fwp, PlistFormat::Xml)
            .unwrap();
        symlink("A", fw.join("Versions/Current")).unwrap();
        symlink("Versions/Current/Resources", fw.join("Resources")).unwrap();
        symlink("Versions/Current/MacKit", fw.join("MacKit")).unwrap();
        symlink("Versions/Current/Frameworks", fw.join("Frameworks")).unwrap();

        let mac_problems = check_app_tree_device_platform(&mac_app).unwrap();
        assert!(
            mac_problems.is_empty(),
            "standard macOS versioned framework must pass: {mac_problems:?}"
        );

        // Escaping symlink inside Versions/Current fails closed (both bundle-root escape and
        // framework-root escape into a sibling directory inside the app bundle).
        let esc_app = tmp.path().join("esc/MacApp.app");
        clone_or_copy_entry(&mac_app, &esc_app).unwrap();
        let outside = tmp.path().join("outside_dir");
        fs::create_dir_all(&outside).unwrap();
        let cur_link = esc_app.join("Contents/Frameworks/MacKit.framework/Versions/Current");
        fs::remove_file(&cur_link).unwrap();
        symlink("../../../../../../outside_dir", &cur_link).unwrap();
        let esc_err = check_app_tree_device_platform(&esc_app)
            .expect_err("bundle-escaping Versions/Current symlink must fail closed");
        let esc_msg = format!("{esc_err:#}");
        assert!(
            esc_msg.contains("escapes") || esc_msg.contains("escaping"),
            "{esc_msg}"
        );

        fs::remove_file(&cur_link).unwrap();
        symlink("../../../MacOS", &cur_link).unwrap();
        let fw_esc_err = check_app_tree_device_platform(&esc_app)
            .expect_err("framework-escaping Versions/Current symlink must fail closed");
        assert!(
            format!("{fw_esc_err:#}").contains("escaping framework bundle"),
            "{fw_esc_err:#}"
        );
    }

    // 2. Simulator slice hidden inside `Frameworks/Sneaky.framework/Versions/A/Sneaky` (NO top-level
    //    symlinks) is caught by BOTH `check_app_tree_device_platform` AND `check_device_installability`.
    let sneaky_app = tmp.path().join("sneaky/Sneaky.app");
    fs::create_dir_all(sneaky_app.join("Frameworks/Sneaky.framework/Versions/A/Resources"))
        .unwrap();
    fs::write(sneaky_app.join("Sneaky"), &ios_exec).unwrap();
    fs::write(
        sneaky_app.join("Frameworks/Sneaky.framework/Versions/A/Sneaky"),
        &sim_dylib,
    )
    .unwrap();
    let mut sp = Dictionary::new();
    sp.insert("CFBundleExecutable".into(), Value::String("Sneaky".into()));
    sp.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.sneaky".into()),
    );
    sp.insert("MinimumOSVersion".into(), Value::String("17.0".into()));
    write_plist_with_format(&sneaky_app.join("Info.plist"), &sp, PlistFormat::Xml).unwrap();
    let mut sfp = Dictionary::new();
    sfp.insert("CFBundleExecutable".into(), Value::String("Sneaky".into()));
    write_plist_with_format(
        &sneaky_app.join("Frameworks/Sneaky.framework/Versions/A/Resources/Info.plist"),
        &sfp,
        PlistFormat::Xml,
    )
    .unwrap();

    let sneaky_problems = check_app_tree_device_platform(&sneaky_app).unwrap();
    assert!(
        sneaky_problems.iter().any(
            |p| p.contains("Frameworks/Sneaky.framework/Versions/A/Sneaky")
                && p.contains("ios-simulator")
        ),
        "hidden Versions/A simulator binary must fail: {sneaky_problems:?}"
    );

    let team = "TEAM776655";
    let mat = test_signing_material();
    let leaf = signing_leaf_certificate(mat).unwrap().to_vec();
    let prof_path = tmp.path().join("sneaky.mobileprovision");
    fs::write(
        &prof_path,
        build_device_profile(
            team,
            &format!("{team}.com.acme.sneaky.*"),
            &["00008140-000A1B2C3D4E5F60"],
            true,
            &[&leaf],
            &[],
        ),
    )
    .unwrap();
    let sneaky_dst = tmp.path().join("sneaky_signed/Sneaky.app");
    prepare_side_by_side_app(
        &sneaky_app,
        &sneaky_dst,
        &SideBySideOptions {
            team_id: team.into(),
            profile_path: Some(prof_path),
            badge_icons: false,
            ..SideBySideOptions::default()
        },
        Some(mat),
    )
    .unwrap();
    let gate = check_device_installability(&sneaky_dst, Some(&leaf)).unwrap();
    assert!(!gate.installable);
    assert!(
        gate.problem_lines()
            .join("\n")
            .contains("Frameworks/Sneaky.framework/Versions/A/Sneaky"),
        "{:?}",
        gate.problem_lines()
    );

    // 3. TwoLayerCodeDylib (`Frameworks/libXCLoomAppCode.dylib`) and DebugDylibCompanion
    //    (`DbgApp.debug.dylib`) targeting PLATFORM_MACOS in an iOS app are rejected!
    let two_mac_app = tmp.path().join("two_mac/TwoMac.app");
    fs::create_dir_all(two_mac_app.join("Frameworks")).unwrap();
    fs::write(two_mac_app.join("TwoMac"), &ios_exec).unwrap();
    fs::write(
        two_mac_app.join("Frameworks/libXCLoomAppCode.dylib"),
        &macos_dylib,
    )
    .unwrap();
    let mut two_p = Dictionary::new();
    two_p.insert("CFBundleExecutable".into(), Value::String("TwoMac".into()));
    two_p.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.twomac".into()),
    );
    two_p.insert("MinimumOSVersion".into(), Value::String("17.0".into()));
    two_p.insert(
        xcloom_core::macho::XCLOOM_CODE_DYLIB_REL_PATH_PLIST_KEY.into(),
        Value::String("Frameworks/libXCLoomAppCode.dylib".into()),
    );
    write_plist_with_format(&two_mac_app.join("Info.plist"), &two_p, PlistFormat::Xml).unwrap();
    let two_mac_problems = check_app_tree_device_platform(&two_mac_app).unwrap();
    assert!(
        two_mac_problems
            .iter()
            .any(|p| p.contains("libXCLoomAppCode.dylib") && p.contains("macos")),
        "macOS two-layer code dylib in iOS app must fail: {two_mac_problems:?}"
    );

    let dbg_mac_app = tmp.path().join("dbg_mac/DbgApp.app");
    fs::create_dir_all(&dbg_mac_app).unwrap();
    fs::write(dbg_mac_app.join("DbgApp"), &ios_stub).unwrap();
    fs::write(dbg_mac_app.join("DbgApp.debug.dylib"), &macos_dylib).unwrap();
    let mut dbg_p = Dictionary::new();
    dbg_p.insert("CFBundleExecutable".into(), Value::String("DbgApp".into()));
    dbg_p.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.dbgmac".into()),
    );
    dbg_p.insert("MinimumOSVersion".into(), Value::String("17.0".into()));
    write_plist_with_format(&dbg_mac_app.join("Info.plist"), &dbg_p, PlistFormat::Xml).unwrap();
    let dbg_mac_problems = check_app_tree_device_platform(&dbg_mac_app).unwrap();
    assert!(
        dbg_mac_problems
            .iter()
            .any(|p| p.contains("DbgApp.debug.dylib") && p.contains("macos")),
        "macOS debug.dylib companion in iOS app must fail: {dbg_mac_problems:?}"
    );

    // 4. Fat primary executable mixing PLATFORM_IOS + PLATFORM_MACOS in a flat iOS app is rejected.
    let mut fat = Vec::new();
    let slice0_off: u32 = 0x1000;
    let slice1_off: u32 = slice0_off + ((ios_exec.len() as u32 + 0xfff) & !0xfff);
    fat.extend_from_slice(&0xcafe_babeu32.to_be_bytes());
    fat.extend_from_slice(&2u32.to_be_bytes());
    fat.extend_from_slice(&0x0100_000cu32.to_be_bytes()); // arm64 PLATFORM_IOS
    fat.extend_from_slice(&0u32.to_be_bytes());
    fat.extend_from_slice(&slice0_off.to_be_bytes());
    fat.extend_from_slice(&(ios_exec.len() as u32).to_be_bytes());
    fat.extend_from_slice(&12u32.to_be_bytes());
    fat.extend_from_slice(&0x0100_0007u32.to_be_bytes()); // x86_64 PLATFORM_MACOS
    fat.extend_from_slice(&3u32.to_be_bytes());
    fat.extend_from_slice(&slice1_off.to_be_bytes());
    let macos_x86_exec = synth_platform_macho64(
        0x0100_0007,
        2,
        Some(xcloom_core::macho::PLATFORM_MACOS),
        false,
        None,
        false,
    );
    fat.extend_from_slice(&(macos_x86_exec.len() as u32).to_be_bytes());
    fat.extend_from_slice(&12u32.to_be_bytes());
    fat.resize(slice0_off as usize, 0);
    fat.extend_from_slice(&ios_exec);
    fat.resize(slice1_off as usize, 0);
    fat.extend_from_slice(&macos_x86_exec);

    let fat_app = tmp.path().join("fat_ios_mac/FatApp.app");
    fs::create_dir_all(&fat_app).unwrap();
    fs::write(fat_app.join("FatApp"), &fat).unwrap();
    let mut fat_p = Dictionary::new();
    fat_p.insert("CFBundleExecutable".into(), Value::String("FatApp".into()));
    fat_p.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.fatapp".into()),
    );
    fat_p.insert("MinimumOSVersion".into(), Value::String("17.0".into()));
    write_plist_with_format(&fat_app.join("Info.plist"), &fat_p, PlistFormat::Xml).unwrap();
    let fat_problems = check_app_tree_device_platform(&fat_app).unwrap();
    assert!(
        fat_problems
            .iter()
            .any(|p| p.contains("FatApp") && p.contains("macos")),
        "fat PLATFORM_IOS + PLATFORM_MACOS executable must be rejected: {fat_problems:?}"
    );

    // 5. Watch/*.app with PLATFORM_WATCHOS framework passes while PLATFORM_MACOS fails.
    let watch_host = tmp.path().join("watch_host/Host.app");
    let watch_app = watch_host.join("Watch/Companion.app");
    fs::create_dir_all(watch_app.join("Frameworks/WatchKit.framework")).unwrap();
    fs::write(watch_host.join("Host"), &ios_exec).unwrap();
    fs::write(watch_app.join("Companion"), &watch_exec).unwrap();
    fs::write(
        watch_app.join("Frameworks/WatchKit.framework/WatchKit"),
        &watch_dylib,
    )
    .unwrap();
    let mut hp = Dictionary::new();
    hp.insert("CFBundleExecutable".into(), Value::String("Host".into()));
    hp.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.host".into()),
    );
    write_plist_with_format(&watch_host.join("Info.plist"), &hp, PlistFormat::Xml).unwrap();
    let mut wp = Dictionary::new();
    wp.insert(
        "CFBundleExecutable".into(),
        Value::String("Companion".into()),
    );
    wp.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.host.watch".into()),
    );
    write_plist_with_format(&watch_app.join("Info.plist"), &wp, PlistFormat::Xml).unwrap();
    assert!(
        check_app_tree_device_platform(&watch_host)
            .unwrap()
            .is_empty(),
        "valid Watch/*.app with PLATFORM_WATCHOS framework must pass"
    );

    fs::write(watch_app.join("Frameworks/libBadMac.dylib"), &macos_dylib).unwrap();
    let watch_problems = check_app_tree_device_platform(&watch_host).unwrap();
    assert!(
        watch_problems
            .iter()
            .any(|p| p.contains("Watch/Companion.app")
                && p.contains("Frameworks/libBadMac.dylib")
                && p.contains("watchOS device")),
        "macOS dylib inside Watch/*.app/Frameworks must fail: {watch_problems:?}"
    );
}

#[test]
fn stage_atomic_in_place_swap_dotdot_overlap_and_apply_root_confinement() {
    let tmp = tempfile::tempdir().unwrap();
    let app = tmp.path().join("InPlace.app");
    fs::create_dir_all(&app).unwrap();
    fs::write(app.join("InPlace"), synth_test_macho_arm64()).unwrap();
    let mut plist = Dictionary::new();
    plist.insert("CFBundleExecutable".into(), Value::String("InPlace".into()));
    plist.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.inplace".into()),
    );
    plist.insert(
        "CFBundleDisplayName".into(),
        Value::String("InPlace".into()),
    );
    write_plist_with_format(&app.join("Info.plist"), &plist, PlistFormat::Xml).unwrap();

    // 1. `dst_app` using `nonexistent/../Out.app` to resolve inside `src_app` is rejected without mutating `src_app`.
    let before = snapshot_dir_bytes(&app);
    let sneaky_nested = app.join("nonexistent/../Out.app");
    let overlap_err = prepare_side_by_side_app(
        &app,
        &sneaky_nested,
        &SideBySideOptions {
            badge_icons: false,
            ..SideBySideOptions::default()
        },
        None,
    )
    .expect_err("nonexistent/../ escape into src_app must be rejected");
    assert!(
        format!("{overlap_err:#}").contains("located inside source"),
        "{overlap_err:#}"
    );
    assert_eq!(snapshot_dir_bytes(&app), before);

    // 2. Successful `src_app == dst_app` atomic swap updates bundle cleanly and leaves zero staging dirs.
    let rep = prepare_side_by_side_app(
        &app,
        &app,
        &SideBySideOptions {
            badge_icons: false,
            ..SideBySideOptions::default()
        },
        Some(&SigningMaterial::AdHoc),
    )
    .unwrap();
    assert_eq!(rep.bundle_id, "com.acme.inplace.dev");
    assert!(verify_signature_pure(&app).unwrap().valid);
    let siblings: Vec<String> = fs::read_dir(tmp.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(siblings, vec!["InPlace.app"]);

    // 3. Direct `apply_side_by_side_plan` & `sign_and_verify_staged_app` refuse `../` and absolute
    //    paths in every mutation/signing list, and `sign_and_verify_staged_app` fails closed when
    //    `sign.is_some()` has no `signing_plan`.
    let snap = BundleSnapshot::read(&app).unwrap();
    let base_plan = plan_side_by_side(
        &snap,
        &SideBySidePlanInput {
            options: SideBySidePlanOptions {
                badge_icons: false,
                ..SideBySidePlanOptions::default()
            },
            fallback_display_name: None,
            main_profile: None,
            extra_profiles: Vec::new(),
            runtime_payloads: Vec::new(),
            runtime_min_ios: None,
            overlays: Vec::new(),
            signing: SigningPlanInput::default(),
            now_unix: 1_800_000_000,
        },
    )
    .unwrap();

    // Signing requested with `signing_plan == None` must fail closed (never silently return Ok(0)).
    let missing_plan_err = sign_and_verify_staged_app(
        &app,
        &base_plan,
        &ApplyOutcome {
            any_mutated: false,
            badged_icons: 0,
        },
        Some(&SigningMaterial::AdHoc),
    )
    .expect_err("sign_and_verify_staged_app must reject sign=Some with signing_plan=None");
    assert!(
        format!("{missing_plan_err:#}").contains("no signing_plan"),
        "{missing_plan_err:#}"
    );

    let signed_plan = plan_side_by_side(
        &snap,
        &SideBySidePlanInput {
            options: SideBySidePlanOptions {
                badge_icons: false,
                ..SideBySidePlanOptions::default()
            },
            fallback_display_name: None,
            main_profile: None,
            extra_profiles: Vec::new(),
            runtime_payloads: Vec::new(),
            runtime_min_ios: None,
            overlays: Vec::new(),
            signing: SigningPlanInput {
                requested: true,
                is_adhoc: true,
                leaf_cert_der: None,
            },
            now_unix: 1_800_000_000,
        },
    )
    .unwrap();

    let outside_sentinel = tmp.path().join("outside-plist.plist");
    for bad_rel in [
        PathBuf::from("../outside-plist.plist"),
        outside_sentinel.clone(),
    ] {
        let mut p = base_plan.clone();
        p.plist_writes = vec![PlannedPlistWrite {
            rel_path: bad_rel.clone(),
            dict: Dictionary::new(),
            format: PlistFormat::Xml,
            mutated: true,
        }];
        let err = apply_side_by_side_plan(&app, &p)
            .expect_err("apply_side_by_side_plan must reject escaping plist path");
        assert!(format!("{err:#}").contains("non-confined"), "{err:#}");
        assert!(!outside_sentinel.exists());

        let mut p_prof = base_plan.clone();
        p_prof.plist_writes.clear();
        p_prof.profile_actions = vec![PlannedProfileAction {
            bundle_rel: PathBuf::new(),
            profile_rel: bad_rel.clone(),
            action: ProfileAction::Write(b"evil".to_vec()),
        }];
        let err = apply_side_by_side_plan(&app, &p_prof)
            .expect_err("apply_side_by_side_plan must reject escaping profile path");
        assert!(format!("{err:#}").contains("non-confined"), "{err:#}");

        let mut p_rt = base_plan.clone();
        p_rt.plist_writes.clear();
        p_rt.profile_actions.clear();
        p_rt.runtime_injections = vec![PlannedRuntimeInjection {
            dst_rel: bad_rel.clone(),
            bundle_filename: "evil.dylib".into(),
            install_name: "@executable_path/Frameworks/evil.dylib".into(),
            injection_target_rel: PathBuf::from("InPlace"),
            bytes: Arc::from(b"evil".as_slice()),
        }];
        let err = apply_side_by_side_plan(&app, &p_rt)
            .expect_err("apply_side_by_side_plan must reject escaping runtime dylib path");
        assert!(format!("{err:#}").contains("non-confined"), "{err:#}");

        let mut p_icon = base_plan.clone();
        p_icon.plist_writes.clear();
        p_icon.profile_actions.clear();
        p_icon.icon_badges = vec![PlannedIconBadge {
            rel_path: bad_rel.clone(),
            label: "DEV".into(),
        }];
        let err = apply_side_by_side_plan(&app, &p_icon)
            .expect_err("apply_side_by_side_plan must reject escaping icon path");
        assert!(format!("{err:#}").contains("non-confined"), "{err:#}");

        let mut p_sign_order = signed_plan.clone();
        p_sign_order
            .signing_plan
            .as_mut()
            .unwrap()
            .signing_order
            .push(PlannedSignItem {
                rel_path: bad_rel.clone(),
                kind: SignableItemKind::Dylib,
                bundle_id: "com.acme.evil".into(),
                depth: 1,
            });
        let err = sign_and_verify_staged_app(
            &app,
            &p_sign_order,
            &ApplyOutcome {
                any_mutated: false,
                badged_icons: 0,
            },
            Some(&SigningMaterial::AdHoc),
        )
        .expect_err("sign_and_verify_staged_app must reject escaping signing_order path");
        assert!(format!("{err:#}").contains("non-confined"), "{err:#}");

        let mut p_sign_ent = signed_plan.clone();
        p_sign_ent
            .signing_plan
            .as_mut()
            .unwrap()
            .entitlements_by_rel
            .insert(bad_rel, Dictionary::new());
        let err = sign_and_verify_staged_app(
            &app,
            &p_sign_ent,
            &ApplyOutcome {
                any_mutated: true,
                badged_icons: 0,
            },
            Some(&SigningMaterial::AdHoc),
        )
        .expect_err("sign_and_verify_staged_app must reject escaping entitlements_by_rel path");
        assert!(format!("{err:#}").contains("non-confined"), "{err:#}");
    }
}

#[test]
fn sparkle2_versioned_framework_symlinks_pass_and_frameworks_depth_limit_fails_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let macos_exec = synth_platform_macho64(
        0x0100_000c,
        2,
        Some(xcloom_core::macho::PLATFORM_MACOS),
        false,
        None,
        false,
    );
    let macos_dylib = synth_platform_macho64(
        0x0100_000c,
        6,
        Some(xcloom_core::macho::PLATFORM_MACOS),
        false,
        None,
        false,
    );
    let ios_exec = synth_platform_macho64(
        0x0100_000c,
        2,
        Some(xcloom_core::macho::PLATFORM_IOS),
        false,
        None,
        false,
    );
    let ios_dylib = synth_platform_macho64(
        0x0100_000c,
        6,
        Some(xcloom_core::macho::PLATFORM_IOS),
        false,
        None,
        false,
    );

    // 1. Sparkle 2 layout: `Sparkle.framework/Updater.app -> Versions/Current/Updater.app`,
    //    `Versions/Current -> B`, `Versions/B/Updater.app/Contents/MacOS/Updater`.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let mac_app = tmp.path().join("sparkle/SparkleHost.app");
        fs::create_dir_all(mac_app.join("Contents/MacOS")).unwrap();
        fs::write(mac_app.join("Contents/MacOS/SparkleHost"), &macos_exec).unwrap();
        let mut mp = Dictionary::new();
        mp.insert(
            "CFBundleExecutable".into(),
            Value::String("SparkleHost".into()),
        );
        mp.insert(
            "CFBundleIdentifier".into(),
            Value::String("com.acme.sparklehost".into()),
        );
        write_plist_with_format(&mac_app.join("Contents/Info.plist"), &mp, PlistFormat::Xml)
            .unwrap();

        let fw = mac_app.join("Contents/Frameworks/Sparkle.framework");
        let ver_b = fw.join("Versions/B");
        fs::create_dir_all(ver_b.join("Resources")).unwrap();
        fs::create_dir_all(ver_b.join("Updater.app/Contents/MacOS")).unwrap();
        fs::write(ver_b.join("Sparkle"), &macos_dylib).unwrap();
        fs::write(
            ver_b.join("Updater.app/Contents/MacOS/Updater"),
            &macos_exec,
        )
        .unwrap();
        let mut fwp = Dictionary::new();
        fwp.insert("CFBundleExecutable".into(), Value::String("Sparkle".into()));
        write_plist_with_format(&ver_b.join("Resources/Info.plist"), &fwp, PlistFormat::Xml)
            .unwrap();
        let mut up = Dictionary::new();
        up.insert("CFBundleExecutable".into(), Value::String("Updater".into()));
        up.insert(
            "CFBundleIdentifier".into(),
            Value::String("org.sparkle-project.Sparkle.Updater".into()),
        );
        write_plist_with_format(
            &ver_b.join("Updater.app/Contents/Info.plist"),
            &up,
            PlistFormat::Xml,
        )
        .unwrap();
        symlink("B", fw.join("Versions/Current")).unwrap();
        symlink("Versions/Current/Resources", fw.join("Resources")).unwrap();
        symlink("Versions/Current/Sparkle", fw.join("Sparkle")).unwrap();
        symlink("Versions/Current/Updater.app", fw.join("Updater.app")).unwrap();

        assert!(
            check_app_tree_device_platform(&mac_app).unwrap().is_empty(),
            "Sparkle 2 framework with confined Updater.app symlink must pass"
        );
        // Sign ad-hoc so Stage 1 `collect_signable_bundles` + Stage 4 confinement execute over
        // `Sparkle.framework` and its nested `Versions/B/Updater.app`.
        let dst = tmp.path().join("sparkle_out/SparkleHost.app");
        let rep = prepare_side_by_side_app(
            &mac_app,
            &dst,
            &SideBySideOptions {
                badge_icons: false,
                ..SideBySideOptions::default()
            },
            Some(&SigningMaterial::AdHoc),
        )
        .unwrap();
        assert_eq!(rep.bundle_id, "com.acme.sparklehost.dev");
        assert!(
            rep.signed_items >= 3,
            "must sign host app, Sparkle.framework, and Versions/B/Updater.app: {}",
            rep.signed_items
        );
        assert!(verify_signature_pure(&dst).unwrap().valid);

        // Framework symlink relaxation MUST NOT leak into nested `Versions/B/Updater.app`:
        // a relative `.dylib` symlink inside `Updater.app` must still be refused.
        let inner_sym = ver_b.join("Updater.app/Contents/MacOS/libSneaky.dylib");
        symlink("Updater", &inner_sym).unwrap();
        let leak_err = check_app_tree_device_platform(&mac_app)
            .expect_err("symlinked .dylib inside nested Updater.app must be refused");
        assert!(
            format!("{leak_err:#}").contains("refusing symlinked bundle component"),
            "{leak_err:#}"
        );
        fs::remove_file(&inner_sym).unwrap();

        // Dangling symlink inside the framework fails closed.
        let dangling_link = fw.join("Versions/Broken");
        symlink("NoSuchVersion", &dangling_link).unwrap();
        let dangling_err = check_app_tree_device_platform(&mac_app)
            .expect_err("dangling symlink inside framework must fail closed");
        assert!(
            format!("{dangling_err:#}").contains("dangling"),
            "{dangling_err:#}"
        );
        fs::remove_file(&dangling_link).unwrap();

        // Escaping `Updater.app` symlink inside the framework fails closed.
        let outside_updater = tmp.path().join("outside_updater.app");
        fs::create_dir_all(&outside_updater).unwrap();
        fs::remove_file(fw.join("Updater.app")).unwrap();
        symlink("../../../../../outside_updater.app", fw.join("Updater.app")).unwrap();
        let esc_err = check_app_tree_device_platform(&mac_app)
            .expect_err("escaping Updater.app symlink inside framework must fail closed");
        assert!(
            format!("{esc_err:#}").contains("escaping framework bundle"),
            "{esc_err:#}"
        );
    }

    // 2. Exceeding `MAX_FRAMEWORKS_DEPTH` fails closed rather than silently stopping.
    let deep_app = tmp.path().join("deep/Deep.app");
    fs::create_dir_all(&deep_app).unwrap();
    fs::write(deep_app.join("Deep"), &ios_exec).unwrap();
    let mut dp = Dictionary::new();
    dp.insert("CFBundleExecutable".into(), Value::String("Deep".into()));
    dp.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.deep".into()),
    );
    dp.insert("MinimumOSVersion".into(), Value::String("17.0".into()));
    write_plist_with_format(&deep_app.join("Info.plist"), &dp, PlistFormat::Xml).unwrap();

    let mut cur = deep_app.clone();
    for lvl in 0..=9 {
        cur = cur.join("Frameworks").join(format!("L{lvl}.framework"));
        fs::create_dir_all(&cur).unwrap();
        fs::write(cur.join(format!("L{lvl}")), &ios_dylib).unwrap();
        let mut fwp = Dictionary::new();
        fwp.insert(
            "CFBundleExecutable".into(),
            Value::String(format!("L{lvl}")),
        );
        write_plist_with_format(&cur.join("Info.plist"), &fwp, PlistFormat::Xml).unwrap();
    }
    let depth_err = check_app_tree_device_platform(&deep_app)
        .expect_err("nested Frameworks depth above MAX_FRAMEWORKS_DEPTH must fail closed");
    assert!(
        format!("{depth_err:#}").contains("depth exceeded"),
        "{depth_err:#}"
    );

    // 3. Corrupt nested `.appex` `Info.plist` yields a per-bundle `InvalidInfoPlist` diagnostic
    //    (Ok report with `installable == false`) instead of aborting the whole tree scan.
    let corrupt_app = tmp.path().join("corrupt_ext/Host.app");
    fs::create_dir_all(corrupt_app.join("PlugIns/Broken.appex")).unwrap();
    fs::write(corrupt_app.join("Host"), &ios_exec).unwrap();
    let mut hp = Dictionary::new();
    hp.insert("CFBundleExecutable".into(), Value::String("Host".into()));
    hp.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.host".into()),
    );
    hp.insert("MinimumOSVersion".into(), Value::String("17.0".into()));
    write_plist_with_format(&corrupt_app.join("Info.plist"), &hp, PlistFormat::Xml).unwrap();
    fs::write(
        corrupt_app.join("PlugIns/Broken.appex/Info.plist"),
        b"<<<not valid plist xml>>>",
    )
    .unwrap();

    let platform_lines = check_app_tree_device_platform(&corrupt_app).unwrap();
    assert!(
        platform_lines
            .iter()
            .any(|l| l.contains("PlugIns/Broken.appex") && l.contains("Info.plist")),
        "corrupt nested .appex Info.plist must produce per-bundle platform problem: {platform_lines:?}"
    );
    let gate = check_device_installability(&corrupt_app, None).unwrap();
    assert!(!gate.installable);
    let ext_check = gate
        .bundles
        .iter()
        .find(|b| b.bundle == "PlugIns/Broken.appex")
        .expect("Broken.appex bundle entry present in InstallabilityReport");
    assert!(
        ext_check.problems.iter().any(|p| p.contains("Info.plist")),
        "corrupt nested .appex must surface InvalidInfoPlist problem: {:?}",
        ext_check.problems
    );
}

fn synth_commercial_macho64(
    raw_headerpad: usize,
    dylib_loads: &[&str],
    symbols: &[&str],
    objc_classnames: &[&str],
) -> Vec<u8> {
    let mut extra_cmds: Vec<u8> = Vec::new();
    let mut ncmds = 2u32; // __TEXT + __LINKEDIT

    // LC_BUILD_VERSION (PLATFORM_IOS, 17.0)
    extra_cmds.extend_from_slice(&0x32u32.to_le_bytes());
    extra_cmds.extend_from_slice(&24u32.to_le_bytes());
    extra_cmds.extend_from_slice(&xcloom_core::macho::PLATFORM_IOS.to_le_bytes());
    extra_cmds.extend_from_slice(&(17u32 << 16).to_le_bytes());
    extra_cmds.extend_from_slice(&(17u32 << 16).to_le_bytes());
    extra_cmds.extend_from_slice(&0u32.to_le_bytes());
    ncmds += 1;

    for &dylib in dylib_loads {
        let sz = xcloom_core::macho::lc_load_dylib_cmdsize(dylib, true).unwrap();
        let mut cmd = vec![0u8; sz];
        cmd[0..4].copy_from_slice(&0x0cu32.to_le_bytes());
        cmd[4..8].copy_from_slice(&(sz as u32).to_le_bytes());
        cmd[8..12].copy_from_slice(&24u32.to_le_bytes());
        cmd[12..16].copy_from_slice(&2u32.to_le_bytes());
        cmd[16..20].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        cmd[20..24].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        cmd[24..24 + dylib.len()].copy_from_slice(dylib.as_bytes());
        extra_cmds.extend_from_slice(&cmd);
        ncmds += 1;
    }

    let mut objc_data = Vec::new();
    for &cls in objc_classnames {
        objc_data.extend_from_slice(cls.as_bytes());
        objc_data.push(0);
    }
    let text_nsects = if objc_data.is_empty() { 1usize } else { 2usize };
    let text_seg_cmd_size = 72 + text_nsects * 80;

    let has_symtab = !symbols.is_empty();
    let symtab_cmd_size = if has_symtab { 24usize } else { 0usize };
    if has_symtab {
        ncmds += 1;
    }

    let sizeofcmds = text_seg_cmd_size + 72 + extra_cmds.len() + symtab_cmd_size;
    let cmds_end = 32 + sizeofcmds;
    let text_off = cmds_end + raw_headerpad;
    let objc_off = text_off + 16;
    let linkedit_off = (objc_off + objc_data.len() + 64 + 0xfff) & !0xfff;

    let mut strtab = vec![0u8];
    let mut nlist_buf = Vec::new();
    for &sym in symbols {
        let strx = strtab.len() as u32;
        strtab.extend_from_slice(sym.as_bytes());
        strtab.push(0);
        nlist_buf.extend_from_slice(&strx.to_le_bytes());
        nlist_buf.push(0x01); // N_UNDF | N_EXT
        nlist_buf.push(0); // n_sect
        nlist_buf.extend_from_slice(&0u16.to_le_bytes());
        nlist_buf.extend_from_slice(&0u64.to_le_bytes());
    }
    let symoff = linkedit_off;
    let stroff = symoff + nlist_buf.len();
    let total_len = ((stroff + strtab.len() + 64) + 0xfff) & !0xfff;

    let mut bin = vec![0u8; total_len];
    for (i, w) in [
        0xfeed_facfu32,
        0x0100_000c,
        0,
        2,
        ncmds,
        sizeofcmds as u32,
        0x0020_0085,
        0,
    ]
    .into_iter()
    .enumerate()
    {
        bin[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }

    // __TEXT
    let c0 = 32usize;
    bin[c0..c0 + 4].copy_from_slice(&0x19u32.to_le_bytes());
    bin[c0 + 4..c0 + 8].copy_from_slice(&(text_seg_cmd_size as u32).to_le_bytes());
    bin[c0 + 8..c0 + 14].copy_from_slice(b"__TEXT");
    bin[c0 + 24..c0 + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    bin[c0 + 32..c0 + 40].copy_from_slice(&(linkedit_off as u64).to_le_bytes());
    bin[c0 + 48..c0 + 56].copy_from_slice(&(linkedit_off as u64).to_le_bytes());
    bin[c0 + 56..c0 + 60].copy_from_slice(&5u32.to_le_bytes());
    bin[c0 + 60..c0 + 64].copy_from_slice(&5u32.to_le_bytes());
    bin[c0 + 64..c0 + 68].copy_from_slice(&(text_nsects as u32).to_le_bytes());
    let s0 = c0 + 72;
    bin[s0..s0 + 6].copy_from_slice(b"__text");
    bin[s0 + 16..s0 + 22].copy_from_slice(b"__TEXT");
    bin[s0 + 32..s0 + 40].copy_from_slice(&(0x1_0000_0000u64 + text_off as u64).to_le_bytes());
    bin[s0 + 40..s0 + 48].copy_from_slice(&4u64.to_le_bytes());
    bin[s0 + 48..s0 + 52].copy_from_slice(&(text_off as u32).to_le_bytes());
    bin[s0 + 52..s0 + 56].copy_from_slice(&2u32.to_le_bytes());
    bin[s0 + 64..s0 + 68].copy_from_slice(&0x8000_0400u32.to_le_bytes());
    bin[text_off..text_off + 4].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());
    if !objc_data.is_empty() {
        let s1 = s0 + 80;
        bin[s1..s1 + 16].copy_from_slice(b"__objc_classname");
        bin[s1 + 16..s1 + 22].copy_from_slice(b"__TEXT");
        bin[s1 + 32..s1 + 40].copy_from_slice(&(0x1_0000_0000u64 + objc_off as u64).to_le_bytes());
        bin[s1 + 40..s1 + 48].copy_from_slice(&(objc_data.len() as u64).to_le_bytes());
        bin[s1 + 48..s1 + 52].copy_from_slice(&(objc_off as u32).to_le_bytes());
        bin[objc_off..objc_off + objc_data.len()].copy_from_slice(&objc_data);
    }

    // __LINKEDIT
    let c1 = c0 + text_seg_cmd_size;
    bin[c1..c1 + 4].copy_from_slice(&0x19u32.to_le_bytes());
    bin[c1 + 4..c1 + 8].copy_from_slice(&72u32.to_le_bytes());
    bin[c1 + 8..c1 + 18].copy_from_slice(b"__LINKEDIT");
    bin[c1 + 24..c1 + 32].copy_from_slice(&(0x1_0000_0000u64 + linkedit_off as u64).to_le_bytes());
    bin[c1 + 32..c1 + 40].copy_from_slice(&((total_len - linkedit_off) as u64).to_le_bytes());
    bin[c1 + 40..c1 + 48].copy_from_slice(&(linkedit_off as u64).to_le_bytes());
    bin[c1 + 48..c1 + 56].copy_from_slice(&((total_len - linkedit_off) as u64).to_le_bytes());
    bin[c1 + 56..c1 + 60].copy_from_slice(&1u32.to_le_bytes());
    bin[c1 + 60..c1 + 64].copy_from_slice(&1u32.to_le_bytes());

    let mut cur = c1 + 72;
    bin[cur..cur + extra_cmds.len()].copy_from_slice(&extra_cmds);
    cur += extra_cmds.len();

    if has_symtab {
        bin[cur..cur + 4].copy_from_slice(&0x02u32.to_le_bytes()); // LC_SYMTAB
        bin[cur + 4..cur + 8].copy_from_slice(&24u32.to_le_bytes());
        bin[cur + 8..cur + 12].copy_from_slice(&(symoff as u32).to_le_bytes());
        bin[cur + 12..cur + 16].copy_from_slice(&(symbols.len() as u32).to_le_bytes());
        bin[cur + 16..cur + 20].copy_from_slice(&(stroff as u32).to_le_bytes());
        bin[cur + 20..cur + 24].copy_from_slice(&(strtab.len() as u32).to_le_bytes());
        bin[symoff..symoff + nlist_buf.len()].copy_from_slice(&nlist_buf);
        bin[stroff..stroff + strtab.len()].copy_from_slice(&strtab);
    }

    bin
}

#[test]
fn prepare_side_by_side_preflights_tight_headerpad_before_mutating_dst() {
    let tmp = tempfile::tempdir().unwrap();
    let src_app = tmp.path().join("src/TightApp.app");
    fs::create_dir_all(&src_app).unwrap();
    let tight_exec = synth_commercial_macho64(32, &[], &[], &[]);
    fs::write(src_app.join("TightApp"), &tight_exec).unwrap();
    let mut info = Dictionary::new();
    info.insert(
        "CFBundleExecutable".into(),
        Value::String("TightApp".into()),
    );
    info.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.tight".into()),
    );
    info.insert("MinimumOSVersion".into(), Value::String("17.0".into()));
    write_plist_with_format(&src_app.join("Info.plist"), &info, PlistFormat::Xml).unwrap();

    let src_before = snapshot_dir_bytes(&src_app);

    let rt_dylib_bytes = synth_platform_macho64(
        0x0100_000c,
        6,
        Some(xcloom_core::macho::PLATFORM_IOS),
        false,
        None,
        false,
    );
    let rt_kernel = tmp.path().join("libXCLoomHotKernel.dylib");
    let rt_overlay = tmp.path().join("libXCLoomDevOverlay.dylib");
    fs::write(&rt_kernel, &rt_dylib_bytes).unwrap();
    fs::write(&rt_overlay, &rt_dylib_bytes).unwrap();

    let dst_app = tmp.path().join("out/TightApp.app");
    let opts = SideBySideOptions {
        badge_icons: false,
        inject_runtime_dylibs: vec![
            RuntimeDylibInjection {
                source: rt_kernel.clone(),
                bundle_filename: "libXCLoomHotKernel.dylib".into(),
            },
            RuntimeDylibInjection {
                source: rt_overlay.clone(),
                bundle_filename: "libXCLoomDevOverlay.dylib".into(),
            },
        ],
        ..SideBySideOptions::default()
    };

    let err = prepare_side_by_side_app(&src_app, &dst_app, &opts, Some(&SigningMaterial::AdHoc))
        .expect_err("tight 32 B headerpad must fail during Stage 2 planning");
    let msg = format!("{err:#}");
    for needle in [
        "insufficient Mach-O header padding",
        "TightApp",
        "-Wl,-headerpad,0x100",
        "-Wl,-headerpad_max_install_names",
        "--no-runtime",
    ] {
        assert!(msg.contains(needle), "missing `{needle}` in error: {msg}");
    }
    assert!(
        !msg.contains("ENABLE_DEBUG_DYLIB=NO") && !msg.contains("--no-overlay"),
        "unexpected obsolete/inapplicable advice in: {msg}"
    );
    assert!(
        !dst_app.exists(),
        "dst_app must not be committed when Stage 2 headerpad preflight fails"
    );
    assert_eq!(snapshot_dir_bytes(&src_app), src_before);

    // Non-zero bytes inside an otherwise ample headerpad also fail closed in Stage 2 before commit.
    let dirty_src = tmp.path().join("src/DirtyPad.app");
    fs::create_dir_all(&dirty_src).unwrap();
    let mut dirty_exec = synth_commercial_macho64(256, &[], &[], &[]);
    let dirty_hdr = xcloom_core::macho::inspect_macho_headerpad(&dirty_exec).unwrap();
    dirty_exec[dirty_hdr.load_commands_end_offset as usize + 4] = 0x55;
    fs::write(dirty_src.join("TightApp"), &dirty_exec).unwrap();
    write_plist_with_format(&dirty_src.join("Info.plist"), &info, PlistFormat::Xml).unwrap();
    let dirty_dst = tmp.path().join("out/DirtyPad.app");
    let dirty_err =
        prepare_side_by_side_app(&dirty_src, &dirty_dst, &opts, Some(&SigningMaterial::AdHoc))
            .expect_err("non-zero headerpad must fail during Stage 2 planning");
    assert!(
        format!("{dirty_err:#}").contains("non-zero bytes found in Mach-O headerpad"),
        "{dirty_err:#}"
    );
    assert!(!dirty_dst.exists());

    // Without runtime injection (--no-runtime), the exact same tight binary packages cleanly.
    let no_rt_opts = SideBySideOptions {
        badge_icons: false,
        ..SideBySideOptions::default()
    };
    let rep = prepare_side_by_side_app(
        &src_app,
        &dst_app,
        &no_rt_opts,
        Some(&SigningMaterial::AdHoc),
    )
    .unwrap();
    assert_eq!(rep.bundle_id, "com.acme.tight.dev");
    assert!(!rep.injected_runtime_dylib);
}

#[test]
fn compat_audit_detects_commercial_app_runtime_interference_hazards_without_blocking_gate() {
    use crate::ota::compat_audit::{
        describe_finding, preview_compat_audit, CompatAuditInput, CompatFinding,
    };
    use crate::ota::install_mode::{
        decide_preview_install, InstallGate, InstallGateInput, InstallMode,
    };

    let tmp = tempfile::tempdir().unwrap();
    let app = tmp.path().join("src/Commercial.app");
    fs::create_dir_all(app.join("Frameworks/FirebaseCrashlytics.framework")).unwrap();
    fs::create_dir_all(app.join("Frameworks/IOSSecuritySuite.framework")).unwrap();
    fs::create_dir_all(app.join("Frameworks/PromonShield.framework")).unwrap();

    // Linked Sentry/PLCrashReporter/Appdome/iXGuard + statically linked KSCrash/Bugly
    // + anti-debug `_ptrace`; `_dyld_image_count` must NOT trigger a false-positive RASP note.
    let exec = synth_commercial_macho64(
        256,
        &[
            "@rpath/Sentry.framework/Sentry",
            "@rpath/PLCrashReporter.framework/PLCrashReporter",
            "@rpath/Appdome.framework/Appdome",
            "@rpath/iXGuard.framework/iXGuard",
        ],
        &[
            "_ptrace",
            "__dyld_image_count",
            "_kscrash_install",
            "_OBJC_CLASS_$_Bugly",
        ],
        &[],
    );
    fs::write(app.join("Commercial"), &exec).unwrap();
    let mut info = Dictionary::new();
    info.insert(
        "CFBundleExecutable".into(),
        Value::String("Commercial".into()),
    );
    info.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.commercial".into()),
    );
    info.insert("MinimumOSVersion".into(), Value::String("17.0".into()));
    write_plist_with_format(&app.join("Info.plist"), &info, PlistFormat::Xml).unwrap();

    let leaf = signing_leaf_certificate(test_signing_material())
        .unwrap()
        .to_vec();
    let prof_bytes = build_device_profile(
        "TEAM445599",
        "TEAM445599.com.acme.commercial.dev",
        &["00008140-000A1B2C3D4E5F61"],
        true,
        &[&leaf],
        &[],
    );
    let prof = ProvisioningProfileMeta::from_bytes(prof_bytes).unwrap();
    let profiles = vec![prof];

    let audit = preview_compat_audit(
        &app,
        &CompatAuditInput {
            bundle_id_suffix: ".dev",
            team_id: "TEAM445599",
            profiles: &profiles,
            policy: EntitlementsPolicy::Auto,
            overlay_files: &[],
        },
    )
    .unwrap();
    let root = &audit.bundles[0];

    // 1. Crash reporters detected as informational chaining notes.
    let reporters: Vec<&str> = root
        .findings
        .iter()
        .filter_map(|f| match f {
            CompatFinding::ThirdPartyCrashReporter { sdk } => Some(sdk.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(
        reporters,
        vec![
            "Bugly",
            "FirebaseCrashlytics",
            "KSCrash",
            "PLCrashReporter",
            "Sentry",
        ]
    );
    let cr_desc = describe_finding(&CompatFinding::ThirdPartyCrashReporter {
        sdk: "Sentry".into(),
    });
    assert!(
        cr_desc.contains("chains existing POSIX signal handlers")
            && cr_desc.contains("NSUncaughtExceptionHandler")
            && cr_desc.contains("--no-runtime"),
        "{cr_desc}"
    );

    // 2. RASP / anti-tamper / anti-debug indicators aggregated cleanly without `_dyld_image_count`
    //    false positives and without suggesting `--install-mode in-place`.
    let rasp = root
        .findings
        .iter()
        .find(|f| matches!(f, CompatFinding::AntiTamperOrRasp { .. }))
        .expect("expected AntiTamperOrRasp finding");
    let CompatFinding::AntiTamperOrRasp { indicators } = rasp else {
        unreachable!();
    };
    assert_eq!(
        indicators,
        &vec![
            "Appdome".to_string(),
            "IOSSecuritySuite".to_string(),
            "Promon".to_string(),
            "iXGuard".to_string(),
            "ptrace".to_string(),
        ]
    );
    let rasp_desc = describe_finding(rasp);
    assert!(
        rasp_desc.contains("--no-overlay") && rasp_desc.contains("--no-runtime"),
        "{rasp_desc}"
    );
    assert!(
        !rasp_desc.contains("--install-mode in-place"),
        "must never push users into --install-mode in-place for RASP: {rasp_desc}"
    );

    // 3. All commercial-app runtime interference findings surface as non-blocking notes in
    //    `decide_preview_install`.
    let gate = decide_preview_install(&InstallGateInput {
        mode: InstallMode::SideBySide,
        policy: EntitlementsPolicy::Auto,
        audit: &audit,
        in_place_confirmed: false,
    });
    match gate {
        InstallGate::Pass { notes } => {
            assert!(notes.iter().any(|n| n.contains("FirebaseCrashlytics")));
            assert!(notes.iter().any(|n| n.contains("IOSSecuritySuite")));
        }
        other => panic!("expected Pass with notes, got {other:?}"),
    }

    // 4. Stripped Release binary (zero symbols) still detects ObjC/Swift SDKs via
    //    `__TEXT,__objc_classname`.
    let stripped_app = tmp.path().join("src/Stripped.app");
    fs::create_dir_all(&stripped_app).unwrap();
    fs::write(
        stripped_app.join("Stripped"),
        synth_commercial_macho64(
            256,
            &[],
            &[],
            &[
                "FIRCrashlytics",
                "Bugly",
                "_TtC16IOSSecuritySuite16IOSSecuritySuite",
            ],
        ),
    )
    .unwrap();
    let mut stripped_info = Dictionary::new();
    stripped_info.insert(
        "CFBundleExecutable".into(),
        Value::String("Stripped".into()),
    );
    stripped_info.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.commercial".into()),
    );
    write_plist_with_format(
        &stripped_app.join("Info.plist"),
        &stripped_info,
        PlistFormat::Xml,
    )
    .unwrap();
    let stripped_audit = preview_compat_audit(
        &stripped_app,
        &CompatAuditInput {
            bundle_id_suffix: ".dev",
            team_id: "TEAM445599",
            profiles: &profiles,
            policy: EntitlementsPolicy::Auto,
            overlay_files: &[],
        },
    )
    .unwrap();
    assert!(stripped_audit.bundles[0].findings.iter().any(|f| matches!(
        f,
        CompatFinding::ThirdPartyCrashReporter { sdk } if sdk == "FirebaseCrashlytics"
    )));
    assert!(stripped_audit.bundles[0].findings.iter().any(|f| matches!(
        f,
        CompatFinding::ThirdPartyCrashReporter { sdk } if sdk == "Bugly"
    )));
    assert!(stripped_audit.bundles[0].findings.iter().any(|f| matches!(
        f,
        CompatFinding::AntiTamperOrRasp { indicators } if indicators == &vec!["IOSSecuritySuite".to_string()]
    )));

    // 5. Clean app with `_dyld_image_count` and an unrelated `PromonTools.framework` produces
    //    ZERO false-positive interference findings.
    let clean_app = tmp.path().join("src/Clean.app");
    fs::create_dir_all(clean_app.join("Frameworks/PromonTools.framework")).unwrap();
    fs::write(
        clean_app.join("Clean"),
        synth_commercial_macho64(1024, &[], &["_main", "__dyld_image_count"], &[]),
    )
    .unwrap();
    let mut clean_info = Dictionary::new();
    clean_info.insert("CFBundleExecutable".into(), Value::String("Clean".into()));
    clean_info.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.commercial".into()),
    );
    write_plist_with_format(&clean_app.join("Info.plist"), &clean_info, PlistFormat::Xml).unwrap();
    let clean_audit = preview_compat_audit(
        &clean_app,
        &CompatAuditInput {
            bundle_id_suffix: ".dev",
            team_id: "TEAM445599",
            profiles: &profiles,
            policy: EntitlementsPolicy::Auto,
            overlay_files: &[],
        },
    )
    .unwrap();
    assert!(
        clean_audit.bundles[0].findings.is_empty(),
        "clean app must emit zero false-positive findings: {:?}",
        clean_audit.bundles[0].findings
    );

    // 6. Truncated/corrupt symtab surfaces an explicit non-blocking `RuntimeCompatScanIncomplete`
    //    note rather than silently skipping the binary.
    let trunc_app = tmp.path().join("src/Truncated.app");
    fs::create_dir_all(&trunc_app).unwrap();
    let mut trunc_bin = synth_commercial_macho64(256, &[], &["_main"], &[]);
    let symtab_pos = trunc_bin
        .windows(8)
        .position(|w| {
            u32::from_le_bytes(w[0..4].try_into().unwrap()) == 0x02
                && u32::from_le_bytes(w[4..8].try_into().unwrap()) == 24
        })
        .expect("LC_SYMTAB in fixture");
    trunc_bin[symtab_pos + 20..symtab_pos + 24].copy_from_slice(&0x1000_0000u32.to_le_bytes());
    fs::write(trunc_app.join("Truncated"), &trunc_bin).unwrap();
    let mut trunc_info = Dictionary::new();
    trunc_info.insert(
        "CFBundleExecutable".into(),
        Value::String("Truncated".into()),
    );
    trunc_info.insert(
        "CFBundleIdentifier".into(),
        Value::String("com.acme.commercial".into()),
    );
    write_plist_with_format(&trunc_app.join("Info.plist"), &trunc_info, PlistFormat::Xml).unwrap();
    let trunc_audit = preview_compat_audit(
        &trunc_app,
        &CompatAuditInput {
            bundle_id_suffix: ".dev",
            team_id: "TEAM445599",
            profiles: &profiles,
            policy: EntitlementsPolicy::Auto,
            overlay_files: &[],
        },
    )
    .unwrap();
    assert!(
        trunc_audit.bundles[0].findings.iter().any(|f| matches!(
            f,
            CompatFinding::RuntimeCompatScanIncomplete { binary, .. } if binary == "Truncated"
        )),
        "corrupt symtab must emit RuntimeCompatScanIncomplete: {:?}",
        trunc_audit.bundles[0].findings
    );
}

#[test]
fn prepare_side_by_side_injects_runtime_only_into_host_and_zero_appex_binaries() {
    let tmp = tempfile::tempdir().unwrap();
    let src_app = tmp.path().join("src/MultiExt.app");
    fs::create_dir_all(src_app.join("PlugIns/NotificationService.appex")).unwrap();
    fs::create_dir_all(src_app.join("PlugIns/HomeWidget.appex")).unwrap();
    fs::create_dir_all(src_app.join("Extensions/ShareExt.appex")).unwrap();

    let ios_exec = synth_platform_macho64(
        0x0100_000c,
        2,
        Some(xcloom_core::macho::PLATFORM_IOS),
        false,
        None,
        false,
    );
    // Seed a realistic pre-existing LC_LOAD_DYLIB inside extension binaries so we prove exact
    // before-vs-after equality (zero NEW injections rather than merely empty lists).
    let ios_ext_exec = synth_commercial_macho64(256, &["/usr/lib/libSystem.B.dylib"], &[], &[]);
    let ios_dylib = synth_platform_macho64(
        0x0100_000c,
        6,
        Some(xcloom_core::macho::PLATFORM_IOS),
        false,
        None,
        false,
    );

    fs::write(src_app.join("MultiExt"), &ios_exec).unwrap();
    fs::write(
        src_app.join("PlugIns/NotificationService.appex/NotificationService"),
        &ios_ext_exec,
    )
    .unwrap();
    fs::write(
        src_app.join("PlugIns/HomeWidget.appex/HomeWidget"),
        &ios_ext_exec,
    )
    .unwrap();
    fs::write(
        src_app.join("Extensions/ShareExt.appex/ShareExt"),
        &ios_ext_exec,
    )
    .unwrap();

    let write_plist = |path: &Path, exe: &str, bid: &str| {
        let mut d = Dictionary::new();
        d.insert("CFBundleExecutable".into(), Value::String(exe.into()));
        d.insert("CFBundleIdentifier".into(), Value::String(bid.into()));
        d.insert("MinimumOSVersion".into(), Value::String("17.0".into()));
        write_plist_with_format(path, &d, PlistFormat::Xml).unwrap();
    };
    write_plist(&src_app.join("Info.plist"), "MultiExt", "com.acme.multi");
    write_plist(
        &src_app.join("PlugIns/NotificationService.appex/Info.plist"),
        "NotificationService",
        "com.acme.multi.nse",
    );
    write_plist(
        &src_app.join("PlugIns/HomeWidget.appex/Info.plist"),
        "HomeWidget",
        "com.acme.multi.widget",
    );
    write_plist(
        &src_app.join("Extensions/ShareExt.appex/Info.plist"),
        "ShareExt",
        "com.acme.multi.share",
    );

    let rt_kernel = tmp.path().join("libXCLoomHotKernel.dylib");
    let rt_overlay = tmp.path().join("libXCLoomDevOverlay.dylib");
    fs::write(&rt_kernel, &ios_dylib).unwrap();
    fs::write(&rt_overlay, &ios_dylib).unwrap();

    let dst_app = tmp.path().join("out/MultiExt.app");
    let opts = SideBySideOptions {
        team_id: "TEAM123456".into(),
        badge_icons: false,
        inject_runtime_dylibs: vec![
            RuntimeDylibInjection {
                source: rt_kernel,
                bundle_filename: "libXCLoomHotKernel.dylib".into(),
            },
            RuntimeDylibInjection {
                source: rt_overlay,
                bundle_filename: "libXCLoomDevOverlay.dylib".into(),
            },
        ],
        ..SideBySideOptions::default()
    };

    let rep =
        prepare_side_by_side_app(&src_app, &dst_app, &opts, Some(&SigningMaterial::AdHoc)).unwrap();
    assert!(rep.injected_runtime_dylib);
    assert_eq!(
        rep.injected_runtime_dylib_names,
        vec!["libXCLoomHotKernel.dylib", "libXCLoomDevOverlay.dylib"]
    );
    assert_eq!(
        rep.nested_bundle_ids
            .get("PlugIns/NotificationService.appex")
            .map(String::as_str),
        Some("com.acme.multi.dev.nse")
    );
    assert_eq!(
        rep.nested_bundle_ids
            .get("PlugIns/HomeWidget.appex")
            .map(String::as_str),
        Some("com.acme.multi.dev.widget")
    );
    assert_eq!(
        rep.nested_bundle_ids
            .get("Extensions/ShareExt.appex")
            .map(String::as_str),
        Some("com.acme.multi.dev.share")
    );

    // Host binary receives BOTH runtime LC_LOAD_DYLIB entries and Frameworks/*.dylib copies.
    let host_loads = xcloom_core::macho::parse_macho_dylib_loads(&dst_app.join("MultiExt"))
        .unwrap()
        .into_iter()
        .map(|d| d.path)
        .collect::<Vec<_>>();
    assert!(host_loads
        .iter()
        .any(|p| p == "@executable_path/Frameworks/libXCLoomHotKernel.dylib"));
    assert!(host_loads
        .iter()
        .any(|p| p == "@executable_path/Frameworks/libXCLoomDevOverlay.dylib"));
    assert!(dst_app
        .join("Frameworks/libXCLoomHotKernel.dylib")
        .is_file());
    assert!(dst_app
        .join("Frameworks/libXCLoomDevOverlay.dylib")
        .is_file());

    // Strict `.appex` zero-injection invariant: exact before-vs-after LC_LOAD_DYLIB equality
    // (preserving pre-existing `/usr/lib/libSystem.B.dylib` with zero NEW injections) and zero
    // runtime dylibs inside any extension bundle (protecting 24 MiB NSE / 30 MiB Widget Jetsam).
    for (ext_dir, exe_name) in [
        ("PlugIns/NotificationService.appex", "NotificationService"),
        ("PlugIns/HomeWidget.appex", "HomeWidget"),
        ("Extensions/ShareExt.appex", "ShareExt"),
    ] {
        let src_ext_bin = src_app.join(ext_dir).join(exe_name);
        let before_loads: Vec<String> = xcloom_core::macho::parse_macho_dylib_loads(&src_ext_bin)
            .unwrap()
            .into_iter()
            .map(|d| d.path)
            .collect();
        assert_eq!(before_loads, vec!["/usr/lib/libSystem.B.dylib"]);

        let ext_root = dst_app.join(ext_dir);
        let ext_bin = ext_root.join(exe_name);
        let after_loads: Vec<String> = xcloom_core::macho::parse_macho_dylib_loads(&ext_bin)
            .unwrap()
            .into_iter()
            .map(|d| d.path)
            .collect();
        assert_eq!(
            after_loads, before_loads,
            "{ext_dir}/{exe_name} load commands must remain unchanged (zero new injections)"
        );
        assert!(
            !ext_root
                .join("Frameworks/libXCLoomHotKernel.dylib")
                .exists()
                && !ext_root
                    .join("Frameworks/libXCLoomDevOverlay.dylib")
                    .exists(),
            "{ext_dir} must not contain any embedded XCLoom runtime dylib"
        );
        assert!(verify_signature_pure(&ext_root).unwrap().valid);
    }
    assert!(verify_signature_pure(&dst_app).unwrap().valid);
}

#[path = "ota/preview_compat_tests.rs"]
mod preview_compat;
