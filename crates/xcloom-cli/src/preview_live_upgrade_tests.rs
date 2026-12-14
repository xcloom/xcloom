use super::*;

#[test]
fn full_ota_rebuild_options_use_real_repo_and_vfs_variant_without_mirroring() {
    let spec = PreviewRebuildSpec {
        repo_dir: PathBuf::from("/tmp/example-app"),
        source_tags: true,
        dev_layout: xcloom_direct::DevLayout::SingleBinary,
        scheme: Some("Demo".to_string()),
        team_id: "TEAM123".to_string(),
        adhoc_inspect: true,
        quiet: true,
    };
    let opts = build_full_ota_rebuild_options(&spec);
    assert_eq!(opts.repo_dir, PathBuf::from("/tmp/example-app"));
    assert!(opts.hot_ready);
    assert!(opts.source_tags);
    assert_eq!(opts.dev_layout, xcloom_direct::DevLayout::SingleBinary);
    assert!(opts
        .extra_xcode_args
        .iter()
        .any(|a| a == "ENABLE_DEBUG_DYLIB=NO"));
    assert_eq!(
        opts.effective_build_variant(),
        xcloom_direct::BuildVariant::preview(true, true)
    );

    let two_layer_spec = PreviewRebuildSpec {
        dev_layout: xcloom_direct::DevLayout::TwoLayer,
        ..spec
    };
    let two_layer_opts = build_full_ota_rebuild_options(&two_layer_spec);
    assert_eq!(
        two_layer_opts.dev_layout,
        xcloom_direct::DevLayout::TwoLayer
    );
    assert!(!two_layer_opts
        .extra_xcode_args
        .iter()
        .any(|a| a.starts_with("ENABLE_DEBUG_DYLIB=")));
    assert_eq!(
        two_layer_opts.effective_build_variant(),
        xcloom_direct::BuildVariant {
            source_tags: true,
            hot_ready: true,
            dev_layout: xcloom_direct::DevLayout::TwoLayer,
        }
    );
}
