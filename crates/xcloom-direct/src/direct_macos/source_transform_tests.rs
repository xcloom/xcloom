use super::*;
use proptest::prelude::*;

fn line_positions(text: &str) -> Vec<&str> {
    text.split('\n').collect()
}

#[test]
fn source_tags_transform_preserves_user_lines_uses_uikit_anchor_and_swiftui_group() {
    let variant = BuildVariant::preview(true, true);
    let pipe = TransformPipeline::for_variant(&variant);
    assert_eq!(pipe.passes(), &[SourceTransformKind::SourceTags]);

    let view_src = "import SwiftUI\n\nstruct Group { let x: Int }\n\nstruct Card: View {\n    var body: some View {\n        VStack {\n            Text(\"hi\").accessibilityIdentifier(\"child_id\")\n        }\n    }\n}\n";
    let out = pipe.apply_source(view_src, "Sources/Card.swift").unwrap();
    assert!(out.modified);
    assert_eq!(out.tagged_sites, 1);
    assert!(out.source.contains("var body: some View {"));
    assert!(!out.source.contains("var body: AnyView"));
    assert!(out.source.contains("SwiftUI.Group {"));
    assert!(out.source.contains(".background(_xcloomSourceTagOverlay("));
    assert!(out
        .source
        .contains("_xcloomSourceTagOverlay(\"xcloom.src:Sources/Card.swift:6:Card\")"));
    assert!(out
        .source
        .contains("_XCLoomSourceTagRepresentable(tag: tag)"));
    // Every original user line keeps its exact 1-based line number; footer starts after EOF.
    let orig_lines = line_positions(view_src);
    let new_lines = line_positions(&out.source);
    assert!(new_lines.len() > orig_lines.len());
    assert_eq!(new_lines[0], orig_lines[0]);
    assert_eq!(new_lines[2], orig_lines[2]);
    assert_eq!(new_lines[7], orig_lines[7]);
    assert!(new_lines[5].contains("var body: some View {"));
    assert!(new_lines[orig_lines.len() - 1].starts_with("#if canImport(SwiftUI)"));

    // Strictly idempotent on second run.
    let second = pipe
        .apply_source(&out.source, "Sources/Card.swift")
        .unwrap();
    assert!(!second.modified);
    assert_eq!(second.source, out.source);

    // Non-SwiftUI files stay unmodified.
    let plain_src = "import Foundation\n\nstruct Model { let value: Int }\n";
    let plain_out = pipe.apply_source(plain_src, "Sources/Model.swift").unwrap();
    assert!(!plain_out.modified);
    assert_eq!(plain_out.source, plain_src);
}

#[test]
fn source_tags_gracefully_passes_through_regex_if_split_braces_and_half_typed_swift() {
    let pipe = TransformPipeline::for_variant(&BuildVariant::preview(true, true));
    let cases = [
        (
            "bare_slash_regex",
            "import SwiftUI\nlet rx = /\"([^\"]*)\"/\nstruct V: View { var body: some View { Text(\"x\") } }\n",
        ),
        (
            "if_split_braces",
            "import SwiftUI\n#if DEBUG\nfunc f() {\n#else\nfunc f() {\n#endif\n    print(1)\n}\nstruct V: View { var body: some View { Text(\"x\") } }\n",
        ),
        (
            "half_typed_open_brace",
            "import SwiftUI\nstruct V: View {\n    var body: some View {\n        Text(\"unclosed\n",
        ),
    ];
    for (name, src) in cases {
        let out = pipe
            .apply_source(src, "Sources/Live.swift")
            .unwrap_or_else(|e| panic!("{name} must not fail TransformPipeline: {e:#}"));
        assert!(
            !out.modified && out.source == src,
            "{name} must pass through unmodified so swift-frontend handles it"
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 48,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn prop_source_tags_transform_preserves_exact_user_line_alignment(
        leading_blanks in 0usize..5,
        body_lines in prop::collection::vec("[A-Za-z0-9_ ]{1,18}", 1..6),
        trailing_blanks in 0usize..4,
        trailing_newline in any::<bool>(),
    ) {
        let mut src = String::from("import SwiftUI\n");
        for _ in 0..leading_blanks {
            src.push('\n');
        }
        src.push_str("struct PropView: View {\n");
        let body_decl_line_idx = src.bytes().filter(|&b| b == b'\n').count();
        src.push_str("    var body: some View {\n");
        src.push_str("        VStack {\n");
        for (idx, txt) in body_lines.iter().enumerate() {
            src.push_str(&format!("            Text(\"L{idx}_{txt}\")\n"));
        }
        src.push_str("        }\n");
        src.push_str("    }\n");
        src.push_str("}\n");
        for i in 0..trailing_blanks {
            src.push_str(&format!("// trailing_{i}\n"));
        }
        if !trailing_newline {
            src.push_str("// final_no_nl");
        }

        let pipe = TransformPipeline::for_variant(&BuildVariant::preview(true, true));
        let out = pipe.apply_source(&src, "App/PropView.swift").unwrap();
        prop_assert!(out.modified);

        let orig_lines = line_positions(&src);
        let new_lines = line_positions(&out.source);
        let orig_user_line_count = if src.ends_with('\n') {
            orig_lines.len() - 1
        } else {
            orig_lines.len()
        };
        prop_assert!(new_lines.len() > orig_user_line_count);
        // Every original user line stays at the exact same 1-based line number.
        let expected_line = (body_decl_line_idx + 1) as u32;
        prop_assert_eq!(out.tagged_sites, 1);
        let expected_tag = format!("xcloom.src:App/PropView.swift:{expected_line}:PropView");
        prop_assert!(
            out.source.contains(&expected_tag),
            "missing expected tag {expected_tag}"
        );
        let body_decl_has_prefix = new_lines[body_decl_line_idx].contains("var body: some View");
        prop_assert!(body_decl_has_prefix);
        for (idx, txt) in body_lines.iter().enumerate() {
            let marker = format!("Text(\"L{idx}_{txt}\")");
            let orig_pos = orig_lines.iter().position(|l| l.contains(&marker)).unwrap();
            let new_pos = new_lines.iter().position(|l| l.contains(&marker)).unwrap();
            prop_assert_eq!(orig_pos, new_pos);
        }
        // Footer starts strictly after all original user lines.
        let footer_line = new_lines
            .iter()
            .position(|l| l.contains("#if canImport(SwiftUI)"))
            .unwrap();
        prop_assert!(footer_line >= orig_user_line_count);
    }
}

#[test]
fn resolve_target_sources_materializes_only_modified_files_and_emits_stable_overlay() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let cache = td.path().join("cache");
    fs::create_dir_all(repo.join("Sources")).unwrap();
    let canon_repo = fs::canonicalize(&repo).unwrap();

    let view_file = repo.join("Sources/HomeView.swift");
    let model_file = repo.join("Sources/Model.swift");
    fs::write(
        &view_file,
        "import SwiftUI\nstruct HomeView: View {\n    var body: some View {\n        Text(\"home\")\n    }\n}\n",
    )
    .unwrap();
    fs::write(&model_file, "struct Model { let id: Int }\n").unwrap();

    let stat_cache = StatHashCache::in_memory();
    let variant = BuildVariant::preview(true, true);
    let resolved = ResolvedTargetSwiftSources::resolve(
        &[
            ("Sources/HomeView.swift".to_string(), view_file.clone()),
            ("Sources/Model.swift".to_string(), model_file.clone()),
        ],
        &canon_repo,
        &variant,
        &cache,
        &stat_cache,
    )
    .unwrap();

    assert_eq!(resolved.transformed_count, 1);
    assert_eq!(resolved.tagged_sites, 1);
    assert!(resolved.inputs[0].is_virtual());
    assert!(!resolved.inputs[1].is_virtual());
    assert_eq!(resolved.inputs[1].effective_path(), model_file.as_path());

    let shadow_path = resolved.inputs[0].shadow_path().unwrap().to_path_buf();
    assert!(shadow_path.is_file());
    assert!(shadow_path.starts_with(fs::canonicalize(&cache).unwrap().join("transformed-src")));

    // Emit stable per-(scope, variant) overlay YAML.
    let overlay1 = resolved
        .emit_overlay_for_compile_inputs(
            &cache,
            "target:Demo",
            &repo,
            &[
                "Sources/HomeView.swift".to_string(),
                "Sources/Model.swift".to_string(),
            ],
        )
        .unwrap()
        .expect("overlay YAML emitted");
    let yaml_text = fs::read_to_string(&overlay1).unwrap();
    assert!(yaml_text.contains("\"use-external-names\": false"));
    assert!(yaml_text.contains("HomeView.swift"));
    assert!(!yaml_text.contains("Model.swift"));

    // Editing HomeView.swift produces a NEW shadow path inside the EXACT SAME stable overlay
    // filename so incremental swift-driver keeps master.priors valid for untouched files.
    fs::write(
        &view_file,
        "import SwiftUI\nstruct HomeView: View {\n    var body: some View {\n        Text(\"home-v2\")\n    }\n}\n",
    )
    .unwrap();
    let resolved2 = ResolvedTargetSwiftSources::resolve(
        &[
            ("Sources/HomeView.swift".to_string(), view_file.clone()),
            ("Sources/Model.swift".to_string(), model_file.clone()),
        ],
        &canon_repo,
        &variant,
        &cache,
        &stat_cache,
    )
    .unwrap();
    let shadow2 = resolved2.inputs[0].shadow_path().unwrap().to_path_buf();
    assert_ne!(shadow_path, shadow2);
    let overlay2 = resolved2
        .emit_overlay_for_compile_inputs(
            &cache,
            "target:Demo",
            &repo,
            &[
                "Sources/HomeView.swift".to_string(),
                "Sources/Model.swift".to_string(),
            ],
        )
        .unwrap()
        .expect("stable overlay YAML emitted");
    assert_eq!(overlay1, overlay2);
    assert!(fs::read_to_string(&overlay2)
        .unwrap()
        .contains(&shadow2.display().to_string()));
}

#[test]
fn emit_vfsoverlay_skips_relative_virtual_paths_and_quotes_xcodebuild_metachars() {
    let td = tempfile::tempdir().unwrap();
    let cache = td.path().join("cache");
    let ext = td.path().join("shadow.swift");
    fs::write(&ext, "let x = 1\n").unwrap();
    // Relative virtual path must be rejected/skipped instead of producing an invalid empty dir.
    let skipped = emit_content_addressed_vfsoverlay(
        &cache,
        &[VfsOverlayMapping {
            virtual_path: PathBuf::from("RelativeOnly.swift"),
            external_path: ext,
        }],
    )
    .unwrap();
    assert!(skipped.is_none());

    // Metacharacter quoting in OTHER_SWIFT_FLAGS.
    let mut args =
        vec!["OTHER_SWIFT_FLAGS=$(inherited) -Xfrontend -enable-implicit-dynamic".to_string()];
    merge_vfsoverlay_into_xcodebuild_args(
        &mut args,
        Path::new("/tmp/my cache (1)/$dir/ov\"q'.yaml"),
    );
    assert_eq!(args.len(), 1);
    assert!(args[0].contains("-enable-implicit-dynamic"));
    assert!(
        args[0].contains("-vfsoverlay \"/tmp/my cache (1)/\\$dir/ov\\\"q'.yaml\""),
        "got: {}",
        args[0]
    );
}

#[test]
fn local_spm_and_app_produce_identical_canonical_repo_relative_source_tags() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("MyApp");
    let pkg = repo.join("Packages/UIKitExt/Sources/UIKitExt");
    fs::create_dir_all(&pkg).unwrap();
    let file = pkg.join("BadgeView.swift");
    fs::write(
        &file,
        "import SwiftUI\npublic struct BadgeView: View {\n    public var body: some View {\n        Text(\"b\")\n    }\n}\n",
    )
    .unwrap();
    let canon_repo = fs::canonicalize(&repo).unwrap();
    let cache = td.path().join("cache");
    let stat_cache = StatHashCache::in_memory();
    let variant = BuildVariant::preview(true, true);

    // Local SPM passes package-relative key path ("Sources/UIKitExt/BadgeView.swift") while
    // canon_repo_root is repo root -> tag must be repo-relative ("Packages/UIKitExt/...").
    let spm_resolved = ResolvedTargetSwiftSources::resolve(
        &[("Sources/UIKitExt/BadgeView.swift".to_string(), file.clone())],
        &canon_repo,
        &variant,
        &cache,
        &stat_cache,
    )
    .unwrap();
    assert_eq!(
        spm_resolved.inputs[0].rel_path,
        "Sources/UIKitExt/BadgeView.swift"
    );
    let spm_shadow = fs::read_to_string(spm_resolved.inputs[0].shadow_path().unwrap()).unwrap();

    // Repo-level xcodebuild overlay & hot-patch overlay must produce byte-identical shadow!
    let repo_ov = prepare_repo_source_tags_vfsoverlay_for_variant(&repo, &variant, &cache).unwrap();
    assert_eq!(repo_ov.swift_files_transformed, 1);
    let hot_ov = prepare_hot_target_vfsoverlay(&repo, &[file], &variant, &cache)
        .unwrap()
        .unwrap();
    assert!(spm_shadow
        .contains("xcloom.src:Packages/UIKitExt/Sources/UIKitExt/BadgeView.swift:3:BadgeView"));
    assert!(fs::read_to_string(&hot_ov).unwrap().contains(
        &spm_resolved.inputs[0]
            .shadow_path()
            .unwrap()
            .display()
            .to_string()
    ));
}

#[test]
fn resolve_records_real_swift_paths_in_stat_cache_for_transformed_and_untransformed_files() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("AppRepo");
    let pkg = repo.join("Packages/LocalUI/Sources/LocalUI");
    fs::create_dir_all(&pkg).unwrap();
    let transformed_file = pkg.join("BannerView.swift");
    let plain_file = pkg.join("Model.swift");
    let transformed_src = "import SwiftUI\npublic struct BannerView: View {\n    public var body: some View {\n        Text(\"hi\")\n    }\n}\n";
    let plain_src = "public struct Model { public let id: Int }\n";
    fs::write(&transformed_file, transformed_src).unwrap();
    fs::write(&plain_file, plain_src).unwrap();

    let canon_repo = fs::canonicalize(&repo).unwrap();
    let cache = td.path().join("cache");
    let stat_cache = StatHashCache::in_memory();
    let variant = BuildVariant::preview(true, true);

    let resolved = ResolvedTargetSwiftSources::resolve(
        &[
            (
                "Sources/LocalUI/BannerView.swift".to_string(),
                transformed_file.clone(),
            ),
            (
                "Sources/LocalUI/Model.swift".to_string(),
                plain_file.clone(),
            ),
        ],
        &canon_repo,
        &variant,
        &cache,
        &stat_cache,
    )
    .unwrap();
    assert_eq!(resolved.transformed_count, 1);
    let shadow_path = resolved.inputs[0]
        .shadow_path()
        .expect("SwiftUI file must be transformed into a shadow path")
        .to_path_buf();
    assert!(
        resolved.inputs[1].shadow_path().is_none(),
        "plain Swift model file must remain unmodified on disk"
    );

    let touched: BTreeMap<PathBuf, [u8; 32]> = stat_cache
        .snapshot_touched_entries()
        .into_iter()
        .map(|(p, rec)| (p, rec.sha256))
        .collect();
    let expected_transformed_real: [u8; 32] = Sha256::digest(transformed_src.as_bytes()).into();
    let expected_plain_real: [u8; 32] = Sha256::digest(plain_src.as_bytes()).into();
    assert_eq!(
        touched.get(&transformed_file).copied(),
        Some(expected_transformed_real),
        "stat_cache.snapshot_touched_entries() must record the real path + pre-compile bytes for transformed .swift files"
    );
    assert_eq!(
        touched.get(&plain_file).copied(),
        Some(expected_plain_real),
        "stat_cache.snapshot_touched_entries() must record the real path + pre-compile bytes for unmodified .swift files"
    );
    assert!(
        touched.contains_key(&shadow_path),
        "shadow path must also stay primed in stat_cache for Rule 2 hashing"
    );
}
