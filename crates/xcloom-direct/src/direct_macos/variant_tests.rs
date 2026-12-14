use super::*;
use std::collections::BTreeSet;

#[test]
fn build_variant_id_distinguishes_all_eight_3d_combinations_and_keeps_plain_version_invariant() {
    let mut ids = BTreeSet::new();
    for source_tags in [false, true] {
        for hot_ready in [false, true] {
            for dev_layout in [DevLayout::SingleBinary, DevLayout::TwoLayer] {
                let v = BuildVariant {
                    source_tags,
                    hot_ready,
                    dev_layout,
                };
                let id = v.id();
                assert_eq!(id.as_str().len(), 64);
                assert_eq!(id.short_hex().len(), 16);
                assert!(
                    ids.insert(id.clone()),
                    "duplicate BuildVariantId for {v:?}: {id}"
                );
            }
        }
    }
    assert_eq!(ids.len(), 8);

    // Current single-binary preview without live/source-tags shares identity with plain build.
    assert_eq!(BuildVariant::preview(false, false), BuildVariant::plain());
    assert_eq!(
        BuildVariant::preview(true, false),
        BuildVariant::hot_ready_only()
    );

    // TRANSFORM_PIPELINE_VERSION only affects variants with enabled source transforms.
    assert_eq!(
        BuildVariant::plain().id_with_pipeline_version(1),
        BuildVariant::plain().id_with_pipeline_version(99)
    );
    assert_eq!(
        BuildVariant::hot_ready_only().id_with_pipeline_version(1),
        BuildVariant::hot_ready_only().id_with_pipeline_version(99)
    );
    assert_ne!(
        BuildVariant::preview(true, true).id_with_pipeline_version(1),
        BuildVariant::preview(true, true).id_with_pipeline_version(99)
    );
}

#[test]
fn direct_build_work_dir_preserves_plain_and_discovers_variants_deterministically() {
    let td = tempfile::tempdir().unwrap();
    let dd = td.path();
    let plain = BuildVariant::plain();
    assert_eq!(direct_build_work_dir(dd, &plain), dd.join("direct-build"));

    let hot = BuildVariant::hot_ready_only();
    let hot_dir = direct_build_work_dir(dd, &hot);
    assert_eq!(
        hot_dir,
        dd.join("direct-build")
            .join("variants")
            .join(hot.id().short_hex())
    );

    let tagged = BuildVariant::preview(true, true);
    let tagged_dir = direct_build_work_dir(dd, &tagged);
    assert_ne!(hot_dir, tagged_dir);

    // When no artifacts exist yet, discovery falls back to plain direct-build.
    assert_eq!(
        discover_direct_work_dir(dd, true, |d| d.join("hot-index.json").is_file()),
        dd.join("direct-build")
    );

    // With both plain and hot_ready present, prefer_hot_variants=true selects hot_ready,
    // while prefer_hot_variants=false (BSP) selects plain.
    std::fs::create_dir_all(dd.join("direct-build")).unwrap();
    std::fs::write(dd.join("direct-build/hot-index.json"), b"{}").unwrap();
    std::fs::create_dir_all(&hot_dir).unwrap();
    std::fs::write(hot_dir.join("hot-index.json"), b"{}").unwrap();
    assert_eq!(
        discover_direct_work_dir(dd, true, |d| d.join("hot-index.json").is_file()),
        hot_dir
    );
    assert_eq!(
        discover_direct_work_dir(dd, false, |d| d.join("hot-index.json").is_file()),
        dd.join("direct-build")
    );

    // If only a variant dir exists (no plain index), BSP discovery still finds it.
    std::fs::remove_file(dd.join("direct-build/hot-index.json")).unwrap();
    assert_eq!(
        discover_direct_work_dir(dd, false, |d| d.join("hot-index.json").is_file()),
        hot_dir
    );
}

#[test]
fn xcloom_vfsoverlay_normalization_preserves_user_overlays_and_strip_handles_truncated_tails() {
    let user_overlay = "/repo/config/custom-overlay.yaml";
    let user_overlay_same_dir = "/repo/vfs-overlays/custom-overlay.yaml";
    let ov_a = "/cache/vfs-overlays/0123456789abcdef-fedcba9876543210.yaml";
    let ov_b = "/cache/vfs-overlays/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.yaml";
    let ov_c =
        "/cache/vfs-overlays/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.yaml";
    let ov_d = "/cache/vfs-overlays/1111111111111111-2222222222222222.yaml";
    let ov_e = "/cache/vfs-overlays/cccccccccccccccccccccccccccccccc.yaml";

    assert!(is_xcloom_managed_vfsoverlay_path(ov_a));
    assert!(is_xcloom_managed_vfsoverlay_path(ov_b));
    assert!(is_xcloom_managed_vfsoverlay_path(ov_c));
    assert!(!is_xcloom_managed_vfsoverlay_path(user_overlay));
    assert!(!is_xcloom_managed_vfsoverlay_path(user_overlay_same_dir));

    let raw = vec![
        "-Onone".to_string(),
        "-vfsoverlay".to_string(),
        ov_a.to_string(),
        "-vfsoverlay".to_string(),
        user_overlay.to_string(),
        "-vfsoverlay".to_string(),
        user_overlay_same_dir.to_string(),
        "-Xfrontend".to_string(),
        "-vfsoverlay".to_string(),
        "-Xfrontend".to_string(),
        ov_b.to_string(),
        format!("-vfsoverlay={ov_c}"),
        format!("-vfsoverlay={user_overlay}"),
        "-ivfsoverlay".to_string(),
        ov_d.to_string(),
        "-Xcc".to_string(),
        "-ivfsoverlay".to_string(),
        "-Xcc".to_string(),
        ov_e.to_string(),
        "-D".to_string(),
        "DEBUG".to_string(),
    ];
    let raw2: Vec<String> = raw
        .iter()
        .map(|s| {
            s.replace("0123456789abcdef", "9999999999999999").replace(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "dddddddddddddddddddddddddddddddd",
            )
        })
        .collect();

    let norm1 = normalize_xcloom_vfsoverlay_argv(&raw);
    let norm2 = normalize_xcloom_vfsoverlay_argv(&raw2);
    assert_eq!(norm1, norm2);
    assert!(!norm1.iter().any(|a| a.contains("0123456789abcdef")));
    assert!(norm1.contains(&VFSOVERLAY_CACHE_KEY_SENTINEL.to_string()));
    // User-supplied overlay flags (including one inside a `vfs-overlays/` dir) stay verbatim!
    assert!(norm1.iter().any(|a| a == user_overlay));
    assert!(norm1.iter().any(|a| a == user_overlay_same_dir));
    assert!(norm1
        .iter()
        .any(|a| a == &format!("-vfsoverlay={user_overlay}")));

    let xcloom_stripped = strip_xcloom_vfsoverlay_argv(&raw);
    assert!(!xcloom_stripped
        .iter()
        .any(|a| a.contains("0123456789abcdef")));
    assert!(xcloom_stripped.iter().any(|a| a == user_overlay));
    assert!(xcloom_stripped.iter().any(|a| a == user_overlay_same_dir));
    assert!(xcloom_stripped
        .iter()
        .any(|a| a == &format!("-vfsoverlay={user_overlay}")));

    // Full strip removes all overlays including truncated trailing -Xfrontend/-Xcc forms.
    let mut with_truncated = raw.clone();
    with_truncated.extend([
        "-Xfrontend".to_string(),
        "-vfsoverlay".to_string(),
        "-Xfrontend".to_string(),
    ]);
    let all_stripped = strip_vfsoverlay_argv(&with_truncated);
    assert_eq!(all_stripped, vec!["-Onone", "-D", "DEBUG"]);
    assert!(!contains_vfsoverlay_arg(&all_stripped));

    let trunc_xcc = vec![
        "-I/inc".to_string(),
        "-Xcc".to_string(),
        "-ivfsoverlay".to_string(),
        "-Xcc".to_string(),
    ];
    assert_eq!(strip_vfsoverlay_argv(&trunc_xcc), vec!["-I/inc"]);
}

#[test]
fn discover_direct_hot_work_dir_filters_by_platform_respects_preferred_variant_and_ignores_symlinks(
) {
    let td = tempfile::tempdir().unwrap();
    let dd = td.path().join("dd");
    let outside = td.path().join("outside-variant");
    std::fs::create_dir_all(&outside).unwrap();

    let hot_v = BuildVariant::hot_ready_only();
    let tagged_v = BuildVariant::preview(true, true);
    let hot_dir = direct_build_work_dir(&dd, &hot_v);
    let tagged_dir = direct_build_work_dir(&dd, &tagged_v);
    std::fs::create_dir_all(&hot_dir).unwrap();
    std::fs::create_dir_all(&tagged_dir).unwrap();

    // Symlink entry under variants/ must be ignored by candidate_direct_work_dirs.
    #[cfg(unix)]
    {
        let link_path = dd.join("direct-build/variants/z-symlink");
        std::os::unix::fs::symlink(&outside, &link_path).unwrap();
        let cands = candidate_direct_work_dirs(&dd, true);
        assert!(
            !cands.contains(&link_path),
            "symlink under variants/ must be ignored: {cands:?}"
        );
    }

    let write_idx = |dir: &Path, platform: &str, variant: BuildVariant| {
        let idx = super::super::DirectHotIndex {
            version: 1,
            default_platform: platform.to_string(),
            variant,
            targets: vec![super::super::DirectHotTargetEntry {
                target_name: "Demo".into(),
                module_name: "Demo".into(),
                platform: platform.to_string(),
                hot_ready: variant.hot_ready,
                ..super::super::DirectHotTargetEntry::default()
            }],
            ..super::super::DirectHotIndex::default()
        };
        std::fs::write(
            dir.join("hot-index.json"),
            serde_json::to_vec(&idx).unwrap(),
        )
        .unwrap();
    };

    // Case (a): tagged_hot built for physical `ios`, hot_only built for `ios-simulator`.
    write_idx(&tagged_dir, "ios", tagged_v);
    write_idx(&hot_dir, "ios-simulator", hot_v);
    assert_eq!(
        discover_direct_hot_work_dir_for_platform(&dd, None, Some("ios-simulator")),
        hot_dir,
        "ios-simulator lookup must select hot_only (ios-simulator), never tagged_hot (ios)"
    );
    assert_eq!(
        discover_direct_hot_work_dir_for_platform(&dd, None, Some("ios")),
        tagged_dir,
        "ios lookup must select tagged_hot (ios)"
    );
    // Unknown platform falls back cleanly to first existing hot-index for diagnostics.
    assert_eq!(
        discover_direct_hot_work_dir_for_platform(&dd, None, Some("macos")),
        tagged_dir
    );

    // Case (b): both variants exist for the SAME platform (`ios-simulator`), and an explicit
    // session / dev variant (`hot_ready_only`) selects `hot_dir` over stale `tagged_dir`.
    write_idx(&tagged_dir, "ios-simulator", tagged_v);
    assert_eq!(
        discover_direct_hot_work_dir_for_platform(&dd, Some(&hot_v), Some("ios-simulator")),
        hot_dir,
        "explicit hot_ready_only variant must beat stale tagged_hot on the same platform"
    );
}
