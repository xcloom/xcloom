use super::*;

fn make_solid_png(w: u32, h: u32, rgba: [u8; 4]) -> Vec<u8> {
    // Minimal valid PNG built with zlib for pure unit tests.
    let mut row = Vec::with_capacity((w * 4 + 1) as usize);
    row.push(0u8);
    for _ in 0..w {
        row.extend_from_slice(&rgba);
    }
    let mut raw = Vec::with_capacity(row.len() * h as usize);
    for _ in 0..h {
        raw.extend_from_slice(&row);
    }
    let mut zenc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut zenc, &raw).unwrap();
    let idat = zenc.finish().unwrap();

    let mut png = Vec::new();
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    let push_chunk = |out: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]| {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(tag);
        out.extend_from_slice(data);
        let mut crc_buf = Vec::with_capacity(4 + data.len());
        crc_buf.extend_from_slice(tag);
        crc_buf.extend_from_slice(data);
        out.extend_from_slice(&crc32fast::hash(&crc_buf).to_be_bytes());
    };
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    push_chunk(&mut png, b"IHDR", &ihdr);
    push_chunk(&mut png, b"IDAT", &idat);
    push_chunk(&mut png, b"IEND", &[]);
    png
}

#[test]
fn self_diff_baseline_normalizes_only_observed_content_and_never_structural_diffs() {
    let self_diff = vec![
        ArchiveDiffMismatch {
            category: "content".into(),
            path: "dSYMs/App.app.dSYM/Contents/Resources/Relocations/aarch64/App.yml".into(),
            detail: "file content differs".into(),
        },
        ArchiveDiffMismatch {
            category: "info_plist".into(),
            path: "Products/Applications/App.app/Info.plist".into(),
            detail: "plist key 'BuildMachineOSBuild' differs: lhs=A vs rhs=B".into(),
        },
        ArchiveDiffMismatch {
            category: "plist_resource".into(),
            path: "Products/Applications/App.app/Settings.plist".into(),
            detail: "plist key 'BuildDate' differs: lhs=1 vs rhs=2".into(),
        },
        // Assets.car and structural diffs must NEVER enter the baseline.
        ArchiveDiffMismatch {
            category: "assets_car".into(),
            path: "Products/Applications/App.app/Assets.car".into(),
            detail: "rendition mismatch".into(),
        },
        ArchiveDiffMismatch {
            category: "file_tree".into(),
            path: "Products/Applications/App.app/Missing.txt".into(),
            detail: "present only in lhs".into(),
        },
    ];
    let baseline = baseline_from_self_diff_mismatches(&self_diff);
    assert!(baseline
        .archive_timestamp_paths
        .contains("dSYMs/App.app.dSYM/Contents/Resources/Relocations/aarch64/App.yml"));
    assert!(baseline.nondeterministic_plist_keys.contains(&(
        "Products/Applications/App.app/Info.plist".into(),
        "info_plist".into(),
        "BuildMachineOSBuild".into(),
    )));
    assert!(baseline.nondeterministic_plist_keys.contains(&(
        "Products/Applications/App.app/Settings.plist".into(),
        "plist_resource".into(),
        "BuildDate".into(),
    )));
    assert!(!baseline.nondeterministic_content_paths.contains(&(
        "Products/Applications/App.app/Assets.car".into(),
        "assets_car".into(),
    )));
    assert!(!baseline.nondeterministic_content_paths.contains(&(
        "Products/Applications/App.app/Missing.txt".into(),
        "file_tree".into(),
    )));

    let mut candidate = vec![
        ArchiveDiffMismatch {
            category: "content".into(),
            path: "dSYMs/App.app.dSYM/Contents/Resources/Relocations/aarch64/App.yml".into(),
            detail: "file content differs".into(),
        },
        // Different category on the same path must not be swallowed by baseline.
        ArchiveDiffMismatch {
            category: "macho_content".into(),
            path: "dSYMs/App.app.dSYM/Contents/Resources/Relocations/aarch64/App.yml".into(),
            detail: "wrong category".into(),
        },
        // Different key in same plist_resource must not be swallowed.
        ArchiveDiffMismatch {
            category: "plist_resource".into(),
            path: "Products/Applications/App.app/Settings.plist".into(),
            detail: "plist key 'EndpointURL' differs: lhs=A vs rhs=B".into(),
        },
        ArchiveDiffMismatch {
            category: "plist_resource".into(),
            path: "Products/Applications/App.app/Settings.plist".into(),
            detail: "plist key 'BuildDate' differs: lhs=1 vs rhs=3".into(),
        },
        ArchiveDiffMismatch {
            category: "content".into(),
            path: "Products/Applications/App.app/config.json".into(),
            detail: "real content diff not in baseline".into(),
        },
        ArchiveDiffMismatch {
            category: "file_tree".into(),
            path: "Products/Applications/App.app/Missing.txt".into(),
            detail: "present only in lhs".into(),
        },
    ];
    let mut normalized = Vec::new();
    apply_self_diff_baseline(&baseline, &mut candidate, &mut normalized);
    assert_eq!(normalized.len(), 2, "{normalized:?}");
    assert_eq!(normalized[0].kind, "archive_timestamp_nondeterminism");
    // Wrong-category, unbaselined plist key, non-baseline content, and file_tree must remain.
    assert_eq!(candidate.len(), 4, "{candidate:?}");
    assert!(candidate.iter().any(|m| m.category == "macho_content"));
    assert!(candidate.iter().any(|m| m.detail.contains("EndpointURL")));
    assert!(candidate.iter().any(|m| m.path.ends_with("config.json")));
    assert!(candidate.iter().any(|m| m.category == "file_tree"));
}

#[test]
fn parse_atos_inline_output_normalizes_paths_and_matches_inline_stacks() {
    let lhs_raw = "inlineHelper(_:) (in ProbeApp) (/tmp/worktree-a/App/App.swift:5)\nprobeCompute(_:) (in ProbeApp) (/tmp/worktree-a/App/App.swift:10)\n";
    let rhs_raw = "inlineHelper(_:) (in ProbeApp) (/tmp/worktree-b/App/App.swift:5)\nprobeCompute(_:) (in ProbeApp) (/tmp/worktree-b/App/App.swift:10)\n";
    let bad_line = "inlineHelper(_:) (in ProbeApp) (/tmp/worktree-b/App/App.swift:99)\nprobeCompute(_:) (in ProbeApp) (/tmp/worktree-b/App/App.swift:10)\n";

    let lf = parse_atos_inline_output(lhs_raw);
    let rf = parse_atos_inline_output(rhs_raw);
    let bf = parse_atos_inline_output(bad_line);
    assert_eq!(lf.len(), 2);
    assert_eq!(lf[0].symbol, "inlineHelper(_:)");
    assert_eq!(lf[0].file_line.as_deref(), Some("App.swift:5"));
    assert_eq!(lf[1].file_line.as_deref(), Some("App.swift:10"));
    assert_eq!(lf, rf);
    assert_ne!(lf, bf);

    let entry = vec![SymbolicationFrame {
        symbol: "probeCompute(_:)".into(),
        file_line: Some("App.swift:9".into()),
    }];
    assert!(symbol_frames_match(
        &entry,
        &entry,
        std::slice::from_ref(&lf),
        &[rf]
    ));
    assert!(!symbol_frames_match(&entry, &entry, &[lf], &[bf]));
}

#[test]
fn compare_assets_car_verifies_identical_and_catches_pixel_change() {
    let td = tempfile::tempdir().unwrap();
    let build_car = |name: &str, rgba: [u8; 4]| -> Vec<u8> {
        let xc = td.path().join(format!("{name}.xcassets"));
        let img = xc.join("Badge.imageset");
        std::fs::create_dir_all(&img).unwrap();
        std::fs::write(
            xc.join("Contents.json"),
            r#"{"info":{"author":"xcode","version":1}}"#,
        )
        .unwrap();
        std::fs::write(
            img.join("Contents.json"),
            r#"{"images":[{"filename":"badge.png","idiom":"universal","scale":"1x"}],"info":{"author":"xcode","version":1}}"#,
        )
        .unwrap();
        std::fs::write(img.join("badge.png"), make_solid_png(8, 8, rgba)).unwrap();
        let out = td.path().join(format!("{name}_out"));
        std::fs::create_dir_all(&out).unwrap();
        let opts = xcloom_car::CompileXcassetsOptions::default();
        let compiled = xcloom_car::compile_xcassets(&xc, &out, &opts).unwrap();
        std::fs::read(&compiled.car_path).unwrap()
    };

    let car_a = build_car("a", [255, 16, 32, 255]);
    let car_a2 = build_car("a2", [255, 16, 32, 255]);
    let car_b = build_car("b", [16, 255, 32, 255]);

    let eq = compare_assets_car_bytes(&car_a, &car_a2).unwrap();
    assert!(eq.equivalent, "{:?}", eq.mismatches);
    assert!(eq.renditions_compared >= 1);
    assert!(eq.pixel_renditions_verified >= 1);

    let diff = compare_assets_car_bytes(&car_a, &car_b).unwrap();
    assert!(
        !diff.equivalent,
        "changed pixels must fail Assets.car parity"
    );
    assert!(!diff.mismatches.is_empty());

    // Negative fixture: opaque codec (e.g. `deepmap2` comp_id=7) with identical dimensions
    // and metadata but different payload bytes must NEVER be promoted to `equivalent = true`.
    let mut car_opaque = car_b.clone();
    let mlec_pos = car_opaque
        .windows(4)
        .position(|w| w == b"MLEC")
        .expect("locate MLEC payload in compiled car");
    car_opaque[mlec_pos + 8..mlec_pos + 12].copy_from_slice(&7u32.to_le_bytes());
    let opaque_rep = compare_assets_car_bytes(&car_a, &car_opaque).unwrap();
    assert!(
        !opaque_rep.equivalent,
        "unverified opaque codec payload diff must never report equivalent=true: {opaque_rep:#?}"
    );
    assert!(
        !opaque_rep.unverified_opaque_renditions.is_empty(),
        "opaque codec rendition must be surfaced in unverified_opaque_renditions: {opaque_rep:#?}"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn diff_assetutil_info_checks_all_entries_in_multi_item_groups() {
    let hdr = serde_json::json!({"AssetType": "Header"});
    let lhs = vec![
        hdr.clone(),
        serde_json::json!({"AssetType": "Image", "Name": "Badge", "Encoding": "ARGB", "Opaque": true}),
        serde_json::json!({"AssetType": "Image", "Name": "Badge", "Encoding": "ARGB", "Opaque": false}),
    ];
    let rhs = vec![
        hdr,
        serde_json::json!({"AssetType": "Image", "Name": "Badge", "Encoding": "ARGB", "Opaque": true}),
        serde_json::json!({"AssetType": "Image", "Name": "Badge", "Encoding": "ARGB", "Opaque": true}),
    ];
    let diffs = diff_assetutil_info(&lhs, &rhs);
    assert!(
        diffs.iter().any(|d| d.contains("Opaque")),
        "second entry diff in multi-item group must be caught: {diffs:?}"
    );
}
