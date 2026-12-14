use super::*;

#[test]
fn parallel_zip_roundtrips_with_inline_hashes_and_permissions() {
    let tmp = tempfile::tempdir().unwrap();
    let stage = tmp.path().join("stage");
    let app = stage.join("Payload").join("Demo.app");
    fs::create_dir_all(&app).unwrap();

    let bin_path = app.join("Demo");
    let bin_bytes = b"\xcf\xfa\xed\xfe".repeat(1024);
    fs::write(&bin_path, &bin_bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let tiny_path = app.join("PkgInfo");
    fs::write(&tiny_path, b"APPL????").unwrap();

    let out_ipa = tmp.path().join("Demo.ipa");
    let info = pack_directory_to_ipa_zip(&stage, &["Payload"], &out_ipa).unwrap();
    let raw_ipa = fs::read(&out_ipa).unwrap();

    assert_eq!(info.ipa_bytes, raw_ipa.len() as u64);
    assert_eq!(info.md5_hex, hex::encode(Md5::digest(&raw_ipa)));
    assert_eq!(info.sha256_hex, hex::encode(Sha256::digest(&raw_ipa)));
}

#[test]
fn zip64_forced_threshold_emits_64bit_headers_eocd64_and_passes_unzip_t() {
    use xcloom_core::zip_read::ZipArchiveReader;

    let tmp = tempfile::tempdir().unwrap();
    let stage = tmp.path().join("stage");
    let app = stage.join("Payload/Z64.app");
    fs::create_dir_all(&app).unwrap();

    let tiny = b"APPL????".to_vec();
    let compressible = br#"{"key":"zip64-test-payload-repeated"}"#.repeat(20); // 740 B (> 128 threshold)
    let stored_png = vec![0xab_u8; 320]; // .png stored, 320 B (> 128 threshold)
    fs::write(app.join("PkgInfo"), &tiny).unwrap();
    fs::write(app.join("config.json"), &compressible).unwrap();
    fs::write(app.join("icon.png"), &stored_png).unwrap();

    let out_ipa = tmp.path().join("Z64.ipa");
    let info = pack_directory_to_ipa_zip_with_options(
        &stage,
        &["Payload"],
        &out_ipa,
        &PackZipOptions {
            zip64_threshold_override: Some(128),
            max_wave_uncompressed_bytes: None,
            max_wave_entries: None,
            stream_threshold_bytes: None,
        },
    )
    .unwrap();

    let raw = fs::read(&out_ipa).unwrap();
    assert_eq!(info.ipa_bytes, raw.len() as u64);
    // Verify ZIP64 EOCD (`0x06064b50`) and ZIP64 EOCD Locator (`0x07064b50`) signatures exist
    assert!(
        raw.windows(4).any(|w| w == 0x0606_4b50u32.to_le_bytes()),
        "missing ZIP64 EOCD signature 0x06064b50"
    );
    assert!(
        raw.windows(4).any(|w| w == 0x0706_4b50u32.to_le_bytes()),
        "missing ZIP64 EOCD Locator signature 0x07064b50"
    );
    // Every entry at or above the threshold carries a 16-byte `0x0001` ZIP64 extra field
    // (uncompressed size, compressed size) in its local header and again in its central
    // record, whose 32-bit size fields hold the 0xffff_ffff sentinel. Offsets stay below
    // 4 GiB, so the central field has no offset (APPNOTE 4.5.3: only marked values).
    let zip64_extra = |uncompressed: u64, compressed: u64| {
        let mut f = vec![0x01, 0x00, 16, 0x00];
        f.extend_from_slice(&uncompressed.to_le_bytes());
        f.extend_from_slice(&compressed.to_le_bytes());
        f
    };
    let count = |needle: &[u8]| raw.windows(needle.len()).filter(|w| *w == needle).count();
    let mut zr = ZipArchiveReader::open(&out_ipa).unwrap();
    let entries = zr.entries().to_vec();
    for name in ["config.json", "icon.png"] {
        let e = entries.iter().find(|e| e.name.ends_with(name)).unwrap();
        assert_eq!(
            count(&zip64_extra(e.uncompressed_size, e.compressed_size)),
            2,
            "{name}: ZIP64 extra field must appear in the local and the central header"
        );
        let sentinel_sizes = [e.crc32.to_le_bytes(), [0xff; 4], [0xff; 4]].concat();
        assert!(
            count(&sentinel_sizes) >= 2,
            "{name}: local and central size fields must hold the ZIP64 sentinel"
        );
    }
    let pkg = entries
        .iter()
        .find(|e| e.name.ends_with("PkgInfo"))
        .unwrap();
    assert_eq!(
        count(&zip64_extra(pkg.uncompressed_size, pkg.compressed_size)),
        0,
        "entries below the threshold stay ZIP32"
    );

    // Verify `ZipArchiveReader` roundtrips every entry cleanly
    let cfg_meta = entries
        .iter()
        .find(|e| e.name == "Payload/Z64.app/config.json")
        .unwrap();
    assert_eq!(zr.read_member_bytes(cfg_meta).unwrap(), compressible);
    let png_meta = entries
        .iter()
        .find(|e| e.name == "Payload/Z64.app/icon.png")
        .unwrap();
    assert_eq!(png_meta.method, 0);
    assert_eq!(zr.read_member_bytes(png_meta).unwrap(), stored_png);
    let pkg_meta = entries
        .iter()
        .find(|e| e.name == "Payload/Z64.app/PkgInfo")
        .unwrap();
    assert_eq!(zr.read_member_bytes(pkg_meta).unwrap(), tiny);

    // Verify `/usr/bin/unzip -t` compatibility on macOS!
    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("/usr/bin/unzip")
            .arg("-t")
            .arg(&out_ipa)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "/usr/bin/unzip -t failed on forced-ZIP64 archive:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn zip_wave_splitting_by_entry_count_and_byte_cap_is_byte_identical() {
    let tmp = tempfile::tempdir().unwrap();
    let stage = tmp.path().join("stage");
    let app = stage.join("Payload/Waves.app");
    fs::create_dir_all(&app).unwrap();
    for i in 0..6 {
        let content = format!("wave-item-{i}-{}", "abcd".repeat(40));
        fs::write(app.join(format!("f{i}.txt")), content.as_bytes()).unwrap();
    }

    let ipa_default = tmp.path().join("default.ipa");
    let ipa_entry_waves = tmp.path().join("entry_waves.ipa");
    let ipa_byte_waves = tmp.path().join("byte_waves.ipa");

    let r0 = pack_directory_to_ipa_zip(&stage, &["Payload"], &ipa_default).unwrap();
    let r1 = pack_directory_to_ipa_zip_with_options(
        &stage,
        &["Payload"],
        &ipa_entry_waves,
        &PackZipOptions {
            zip64_threshold_override: None,
            max_wave_uncompressed_bytes: None,
            max_wave_entries: Some(2),
            stream_threshold_bytes: None,
        },
    )
    .unwrap();
    let r2 = pack_directory_to_ipa_zip_with_options(
        &stage,
        &["Payload"],
        &ipa_byte_waves,
        &PackZipOptions {
            zip64_threshold_override: None,
            max_wave_uncompressed_bytes: Some(128),
            max_wave_entries: None,
            stream_threshold_bytes: None,
        },
    )
    .unwrap();

    assert_eq!(r0.sha256_hex, r1.sha256_hex);
    assert_eq!(r0.sha256_hex, r2.sha256_hex);
    assert_eq!(r0.md5_hex, r1.md5_hex);
    assert_eq!(
        fs::read(&ipa_default).unwrap(),
        fs::read(&ipa_byte_waves).unwrap()
    );
}

#[test]
#[cfg(unix)]
fn zip_preserves_symlinks_and_normalizes_unix_exec_vs_regular_permissions() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    use xcloom_core::zip_read::ZipArchiveReader;

    let tmp = tempfile::tempdir().unwrap();
    let stage = tmp.path().join("stage");
    let fw = stage.join("Payload/App.app/Frameworks/Foo.framework/Versions/A");
    fs::create_dir_all(&fw).unwrap();
    let exec_p = fw.join("Foo");
    fs::write(&exec_p, b"binary-payload-1234567890".repeat(4)).unwrap();
    fs::set_permissions(&exec_p, fs::Permissions::from_mode(0o755)).unwrap();
    let data_p = fw.join("data.txt");
    fs::write(&data_p, b"readonly").unwrap();
    fs::set_permissions(&data_p, fs::Permissions::from_mode(0o600)).unwrap();
    symlink(
        "A",
        stage.join("Payload/App.app/Frameworks/Foo.framework/Versions/Current"),
    )
    .unwrap();

    let out_ipa = tmp.path().join("SymPerm.ipa");
    pack_directory_to_ipa_zip(&stage, &["Payload"], &out_ipa).unwrap();

    let mut zr = ZipArchiveReader::open(&out_ipa).unwrap();
    let entries = zr.entries().to_vec();
    let sym_e = entries
        .iter()
        .find(|e| e.name.ends_with("Versions/Current"))
        .unwrap();
    assert!(sym_e.is_symlink());
    assert_eq!(zr.read_member_bytes(sym_e).unwrap(), b"A");

    let exec_e = entries
        .iter()
        .find(|e| e.name.ends_with("Versions/A/Foo"))
        .unwrap();
    assert_eq!(exec_e.external_attr >> 16, 0o100755);

    let data_e = entries
        .iter()
        .find(|e| e.name.ends_with("Versions/A/data.txt"))
        .unwrap();
    assert_eq!(data_e.external_attr >> 16, 0o100644);
}

#[test]
fn zip_stores_precompressed_extensions_and_tiny_files_without_deflate() {
    use xcloom_core::zip_read::ZipArchiveReader;

    let tmp = tempfile::tempdir().unwrap();
    let stage = tmp.path().join("stage");
    let app = stage.join("Payload/Media.app");
    fs::create_dir_all(&app).unwrap();
    // Compressible repeating payload, yet stored when extension is precompressed
    let rep = vec![b'A'; 512];
    fs::write(app.join("photo.heic"), &rep).unwrap();
    fs::write(app.join("clip.mp4"), &rep).unwrap();
    fs::write(app.join("archive.zst"), &rep).unwrap();
    fs::write(app.join("tiny.json"), b"{\"a\":1}").unwrap(); // < 64 B -> stored
    fs::write(app.join("large.json"), &rep).unwrap(); // >= 64 B -> deflated

    let out_ipa = tmp.path().join("Media.ipa");
    pack_directory_to_ipa_zip(&stage, &["Payload"], &out_ipa).unwrap();
    let zr = ZipArchiveReader::open(&out_ipa).unwrap();
    for name in ["photo.heic", "clip.mp4", "archive.zst", "tiny.json"] {
        let e = zr
            .entries()
            .iter()
            .find(|e| e.name.ends_with(name))
            .unwrap();
        assert_eq!(e.method, 0, "{name} should be Stored (method 0)");
    }
    let def_e = zr
        .entries()
        .iter()
        .find(|e| e.name.ends_with("large.json"))
        .unwrap();
    assert_eq!(def_e.method, 8, "large.json should be Deflated (method 8)");
}

#[test]
fn zip_skips_deflate_on_incompressible_64kib_high_entropy_blob() {
    use xcloom_core::zip_read::ZipArchiveReader;

    let tmp = tempfile::tempdir().unwrap();
    let stage = tmp.path().join("stage");
    let app = stage.join("Payload/Weights.app");
    fs::create_dir_all(&app).unwrap();

    // Deterministic xorshift64 stream (68 KiB >= 65,536 threshold, incompressible)
    let mut s = 0x9e37_79b9_7f4a_7c15u64;
    let mut blob = Vec::with_capacity(69_632);
    for _ in 0..(69_632 / 8) {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        blob.extend_from_slice(&s.to_le_bytes());
    }
    assert!(is_incompressible_large_blob(&blob));
    fs::write(app.join("weights.bin"), &blob).unwrap();

    let out_ipa = tmp.path().join("Weights.ipa");
    pack_directory_to_ipa_zip(&stage, &["Payload"], &out_ipa).unwrap();
    let mut zr = ZipArchiveReader::open(&out_ipa).unwrap();
    let e = zr
        .entries()
        .iter()
        .find(|e| e.name.ends_with("weights.bin"))
        .unwrap()
        .clone();
    assert_eq!(
        e.method, 0,
        "incompressible >64KiB blob must bypass full deflate"
    );
    assert_eq!(zr.read_member_bytes(&e).unwrap(), blob);
}

#[test]
fn zip_excludes_ds_store_and_appledouble_sidecars_and_handles_utf8_names() {
    use xcloom_core::zip_read::ZipArchiveReader;

    let tmp = tempfile::tempdir().unwrap();
    let stage = tmp.path().join("stage");
    let app = stage.join("Payload/Clean.app");
    fs::create_dir_all(&app).unwrap();
    fs::write(app.join(".DS_Store"), b"junk").unwrap();
    fs::write(app.join("._Info.plist"), b"\x00\x05\x16\x07junk").unwrap();
    fs::write(app.join("日本語.json"), br#"{"lang":"ja"}"#).unwrap();

    let out_ipa = tmp.path().join("Clean.ipa");
    pack_directory_to_ipa_zip(&stage, &["Payload"], &out_ipa).unwrap();
    let mut zr = ZipArchiveReader::open(&out_ipa).unwrap();
    let names: Vec<String> = zr.entries().iter().map(|e| e.name.clone()).collect();
    assert!(!names.iter().any(|n| n.contains(".DS_Store")));
    assert!(!names.iter().any(|n| n.contains("._Info.plist")));
    let utf_e = zr
        .entries()
        .iter()
        .find(|e| e.name == "Payload/Clean.app/日本語.json")
        .unwrap()
        .clone();
    assert_eq!(zr.read_member_bytes(&utf_e).unwrap(), br#"{"lang":"ja"}"#);
}

#[test]
fn zip_empty_or_missing_top_dirs_produces_valid_empty_archive() {
    use xcloom_core::zip_read::ZipArchiveReader;

    let tmp = tempfile::tempdir().unwrap();
    let out_ipa = tmp.path().join("Empty.ipa");
    let info = pack_directory_to_ipa_zip(tmp.path(), &["NonExistent"], &out_ipa).unwrap();
    assert_eq!(info.entries_count, 0);
    assert_eq!(info.ipa_bytes, 22);
    let zr = ZipArchiveReader::open(&out_ipa).unwrap();
    assert!(zr.entries().is_empty());
}

#[test]
fn zip_keeps_dot_underscore_resources_and_drops_only_real_appledouble_sidecars() {
    use xcloom_core::zip_read::ZipArchiveReader;

    let tmp = tempfile::tempdir().unwrap();
    let stage = tmp.path().join("stage");
    let app = stage.join("Payload/Dots.app");
    fs::create_dir_all(app.join("._Themes")).unwrap();
    fs::write(app.join("._config.json"), br#"{"env":"prod"}"#).unwrap();
    fs::write(app.join("._Themes/dark.json"), b"{}").unwrap();
    fs::write(app.join("._icon.png"), b"\x00\x05\x16\x07sidecar").unwrap();
    fs::write(app.join("._"), b"x").unwrap();

    let out_ipa = tmp.path().join("Dots.ipa");
    pack_directory_to_ipa_zip(&stage, &["Payload"], &out_ipa).unwrap();
    let mut zr = ZipArchiveReader::open(&out_ipa).unwrap();
    let names: Vec<String> = zr.entries().iter().map(|e| e.name.clone()).collect();
    for kept in [
        "Payload/Dots.app/._config.json",
        "Payload/Dots.app/._Themes/",
        "Payload/Dots.app/._Themes/dark.json",
        "Payload/Dots.app/._",
    ] {
        assert!(
            names.iter().any(|n| n == kept),
            "{kept} missing from {names:?}"
        );
    }
    assert!(!names.iter().any(|n| n.ends_with("._icon.png")));
    let cfg = zr
        .entries()
        .iter()
        .find(|e| e.name.ends_with("._config.json"))
        .unwrap()
        .clone();
    assert_eq!(zr.read_member_bytes(&cfg).unwrap(), br#"{"env":"prod"}"#);
}

#[test]
fn zip_streams_large_files_byte_identical_to_in_memory_path_and_passes_unzip() {
    use xcloom_core::zip_read::ZipArchiveReader;

    let tmp = tempfile::tempdir().unwrap();
    let stage = tmp.path().join("stage");
    let app = stage.join("Payload/Big.app");
    fs::create_dir_all(&app).unwrap();
    let text = b"let value = compute(42) // streaming deflate\n".repeat(6_000); // ~270 KB
    let mut s = 0x2545_f491_4f6c_dd1du64;
    let mut noise = Vec::with_capacity(160_000);
    while noise.len() < 160_000 {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        noise.extend_from_slice(&s.to_le_bytes());
    }
    fs::write(app.join("Main.swift.txt"), &text).unwrap();
    fs::write(app.join("weights.bin"), &noise).unwrap();
    fs::write(app.join("photo.png"), vec![7u8; 90_000]).unwrap();
    fs::write(app.join("small.json"), b"{\"k\":1}").unwrap();

    let in_mem = tmp.path().join("mem.ipa");
    let streamed = tmp.path().join("stream.ipa");
    let a = pack_directory_to_ipa_zip(&stage, &["Payload"], &in_mem).unwrap();
    let b = pack_directory_to_ipa_zip_with_options(
        &stage,
        &["Payload"],
        &streamed,
        &PackZipOptions {
            stream_threshold_bytes: Some(1024),
            ..PackZipOptions::default()
        },
    )
    .unwrap();
    assert_eq!(
        a.sha256_hex, b.sha256_hex,
        "streamed archive must be byte-identical"
    );
    assert_eq!(fs::read(&in_mem).unwrap(), fs::read(&streamed).unwrap());

    let mut zr = ZipArchiveReader::open(&streamed).unwrap();
    let entries = zr.entries().to_vec();
    let get = |name: &str| {
        entries
            .iter()
            .find(|e| e.name.ends_with(name))
            .unwrap()
            .clone()
    };
    assert_eq!(get("Main.swift.txt").method, 8);
    assert_eq!(get("weights.bin").method, 0);
    assert_eq!(get("photo.png").method, 0);
    assert_eq!(zr.read_member_bytes(&get("Main.swift.txt")).unwrap(), text);
    assert_eq!(zr.read_member_bytes(&get("weights.bin")).unwrap(), noise);

    // Apple's unzip as the referee for the streamed (temp-file) path, ZIP64 forced too.
    #[cfg(target_os = "macos")]
    {
        let z64 = tmp.path().join("stream64.ipa");
        pack_directory_to_ipa_zip_with_options(
            &stage,
            &["Payload"],
            &z64,
            &PackZipOptions {
                stream_threshold_bytes: Some(1024),
                zip64_threshold_override: Some(4096),
                ..PackZipOptions::default()
            },
        )
        .unwrap();
        for ipa in [&streamed, &z64] {
            let out = std::process::Command::new("/usr/bin/unzip")
                .arg("-t")
                .arg(ipa)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "unzip -t failed: {}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}

#[test]
fn zip_large_stored_wave_files_skip_the_copy_and_match_the_streamed_bytes() {
    use xcloom_core::zip_read::ZipArchiveReader;

    let tmp = tempfile::tempdir().unwrap();
    let stage = tmp.path().join("stage");
    let app = stage.join("Payload/Stored.app");
    fs::create_dir_all(&app).unwrap();
    let mut s = 0x0123_4567_89ab_cdefu64;
    let mut noise = Vec::with_capacity(STORE_IN_PLACE_MIN_BYTES + 4096);
    while noise.len() < STORE_IN_PLACE_MIN_BYTES + 4096 {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        noise.extend_from_slice(&s.to_le_bytes());
    }
    let png = vec![9u8; STORE_IN_PLACE_MIN_BYTES];
    fs::write(app.join("weights.bin"), &noise).unwrap();
    fs::write(app.join("art.png"), &png).unwrap();
    fs::write(
        app.join("Info.plist"),
        b"<plist version=\"1.0\"><dict/></plist>",
    )
    .unwrap();

    // Default: both big files ride a parallel wave and are written in place.
    let waved = tmp.path().join("waved.ipa");
    let a = pack_directory_to_ipa_zip(&stage, &["Payload"], &waved).unwrap();
    // Streamed: both big files go through `stream_one` instead.
    let streamed = tmp.path().join("streamed.ipa");
    let b = pack_directory_to_ipa_zip_with_options(
        &stage,
        &["Payload"],
        &streamed,
        &PackZipOptions {
            stream_threshold_bytes: Some(4096),
            ..PackZipOptions::default()
        },
    )
    .unwrap();
    assert_eq!(a.sha256_hex, b.sha256_hex);
    assert_eq!(fs::read(&waved).unwrap(), fs::read(&streamed).unwrap());

    let mut zr = ZipArchiveReader::open(&waved).unwrap();
    let entries = zr.entries().to_vec();
    for (name, body) in [("weights.bin", &noise), ("art.png", &png)] {
        let e = entries.iter().find(|e| e.name.ends_with(name)).unwrap();
        assert_eq!(e.method, 0, "{name} must be stored");
        assert_eq!(e.crc32, crc32fast::hash(body));
        let mut out = Vec::new();
        zr.copy_member_verified(e, &mut out).unwrap();
        assert_eq!(&out, body);
    }
}

mod proptests {
    use super::*;
    use proptest::prelude::*;
    use xcloom_core::zip_read::ZipArchiveReader;

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 32,
            max_shrink_iters: 64,
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        #[test]
        fn proptest_parallel_zip_wave_and_zip64_threshold_roundtrip(
            files in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..=1024), 1..=6),
            wave_entries in 1usize..=4,
            wave_bytes in 64u64..=1024,
            use_z64 in any::<bool>(),
            z64_thresh in 64u64..=512,
        ) {
            let tmp = tempfile::tempdir().unwrap();
            let stage = tmp.path().join("stage");
            let app = stage.join("Payload/Fuzz.app");
            fs::create_dir_all(&app).unwrap();
            for (i, data) in files.iter().enumerate() {
                let ext = if i % 3 == 0 { "png" } else { "dat" };
                fs::write(app.join(format!("item_{i}.{ext}")), data).unwrap();
            }

            let out_ipa = tmp.path().join("Fuzz.ipa");
            let info = pack_directory_to_ipa_zip_with_options(
                &stage,
                &["Payload"],
                &out_ipa,
                &PackZipOptions {
                    zip64_threshold_override: if use_z64 { Some(z64_thresh) } else { None },
                    max_wave_uncompressed_bytes: Some(wave_bytes),
                    max_wave_entries: Some(wave_entries),
                    stream_threshold_bytes: None,
                },
            )
            .unwrap();

            let raw = fs::read(&out_ipa).unwrap();
            prop_assert_eq!(info.ipa_bytes, raw.len() as u64);
            prop_assert_eq!(info.sha256_hex, hex::encode(Sha256::digest(&raw)));

            let mut zr = ZipArchiveReader::open(&out_ipa).unwrap();
            let entries = zr.entries().to_vec();
            for (i, expected) in files.iter().enumerate() {
                let ext = if i % 3 == 0 { "png" } else { "dat" };
                let want_name = format!("Payload/Fuzz.app/item_{i}.{ext}");
                let m = entries.iter().find(|e| e.name == want_name).unwrap();
                let actual = zr.read_member_bytes(m).unwrap();
                prop_assert_eq!(&actual, expected);
            }
        }
    }
}
