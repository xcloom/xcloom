use super::*;
use proptest::prelude::*;

fn fast_proptest_config() -> ProptestConfig {
    ProptestConfig {
        cases: 32,
        max_shrink_iters: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

#[test]
fn parses_all_five_swiftui_modifiers_and_ignores_comments_and_strings() {
    let src = r##"import SwiftUI
// .padding(999) ignored in line comment
/* outer /* .cornerRadius(888) */ .opacity(0.11) */
struct HeroCard: View {
    let sample = ".padding(777) .frame(width: 1, height: 1)"
    let raw = #".opacity(0.22)"#
    var body: some View {
        VStack {
            Text("Checkout 🚀")
                .font(.system(size: 18, weight: .semibold))
                .padding(.horizontal, 20)
                .cornerRadius(14)
                .opacity(0.92)
                .frame(width: 320, height: 52)
        }
    }
}
"##;
    let mods = parse_swiftui_modifiers(src);
    assert_eq!(mods.len(), 5, "mods={mods:#?}");

    assert_eq!(mods[0].kind, ModifierKind::Font);
    assert_eq!(mods[0].numeric_value, Some(18.0));
    assert_eq!(mods[0].edge_or_preset.as_deref(), Some(".semibold"));
    assert_eq!(&src[mods[0].byte_start..mods[0].byte_end], mods[0].raw_text);

    assert_eq!(mods[1].kind, ModifierKind::Padding);
    assert_eq!(mods[1].numeric_value, Some(20.0));
    assert_eq!(mods[1].edge_or_preset.as_deref(), Some(".horizontal"));

    assert_eq!(mods[2].kind, ModifierKind::CornerRadius);
    assert_eq!(mods[2].numeric_value, Some(14.0));

    assert_eq!(mods[3].kind, ModifierKind::Opacity);
    assert_eq!(mods[3].numeric_value, Some(0.92));

    assert_eq!(mods[4].kind, ModifierKind::Frame);
    assert_eq!(mods[4].numeric_value, Some(320.0));
    assert_eq!(mods[4].secondary_value, Some(52.0));
}

#[test]
fn exact_byte_span_rewrite_preserves_surrounding_swift_source_verbatim() {
    let src = "struct Card: View {\n    var body: some View {\n        Text(\"Pay\")\n            .padding(.horizontal, 16) // keep comment\n            .cornerRadius(12)\n            .opacity(0.85)\n    }\n}\n";
    let mods = parse_swiftui_modifiers(src);
    assert_eq!(mods.len(), 3);

    let (step1, updated_pad) = rewrite_swiftui_modifier(
        src,
        &ModifierRewriteRequest {
            byte_start: Some(mods[0].byte_start),
            byte_end: Some(mods[0].byte_end),
            numeric_value: Some(28.0),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(step1.contains(".padding(.horizontal, 28) // keep comment"));
    assert_eq!(updated_pad.numeric_value, Some(28.0));

    let mods2 = parse_swiftui_modifiers(&step1);
    let (step2, _) = rewrite_swiftui_modifier(
        &step1,
        &ModifierRewriteRequest {
            index: Some(2),
            numeric_value: Some(0.65),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(step2.contains(".opacity(0.65)"));
    assert_eq!(mods2.len(), 3);
}

#[test]
fn rejects_invalid_byte_spans_and_injection_tokens() {
    let src = "Text(\"Hi\").font(.body)\n";
    assert!(rewrite_swiftui_modifier(
        src,
        &ModifierRewriteRequest {
            byte_start: Some(2),
            byte_end: Some(8),
            numeric_value: Some(14.0),
            ..Default::default()
        }
    )
    .is_err());

    assert!(rewrite_swiftui_modifier(
        src,
        &ModifierRewriteRequest {
            index: Some(0),
            edge_or_preset: Some(".title); evil() //".to_string()),
            ..Default::default()
        }
    )
    .is_err());
}

#[test]
fn parses_bare_padding_and_single_edge_padding_defaults() {
    let src = "VStack { Text(\"A\").padding().padding(.vertical) }\n";
    let mods = parse_swiftui_modifiers(src);
    assert_eq!(mods.len(), 2);
    assert_eq!(mods[0].numeric_value, Some(16.0));
    assert_eq!(mods[0].edge_or_preset, None);
    assert_eq!(mods[1].numeric_value, Some(16.0));
    assert_eq!(mods[1].edge_or_preset.as_deref(), Some(".vertical"));
}

#[test]
fn parses_named_font_presets_headline_title_and_caption() {
    let src = "VStack { Text(\"H\").font(.headline); Text(\"C\").font(.caption) }\n";
    let mods = parse_swiftui_modifiers(src);
    assert_eq!(mods.len(), 2);
    assert_eq!(mods[0].numeric_value, None);
    assert_eq!(mods[0].edge_or_preset.as_deref(), Some(".headline"));
    assert_eq!(mods[1].edge_or_preset.as_deref(), Some(".caption"));
}

#[test]
fn parses_single_dimension_frame_and_min_max_bounds_with_alignment() {
    let src = "Text(\"X\").frame(minWidth: 44, minHeight: 48, alignment: .leading)\n";
    let mods = parse_swiftui_modifiers(src);
    assert_eq!(mods.len(), 1);
    assert_eq!(mods[0].numeric_value, Some(44.0));
    assert_eq!(mods[0].secondary_value, Some(48.0));
    assert_eq!(mods[0].edge_or_preset.as_deref(), Some(".leading"));
}

#[test]
fn rewrites_padding_preserving_or_replacing_edge_argument() {
    let src = "Text(\"A\").padding(.top, 8)\n";
    let (out1, _) = rewrite_swiftui_modifier(
        src,
        &ModifierRewriteRequest {
            index: Some(0),
            numeric_value: Some(24.0),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(out1, "Text(\"A\").padding(.top, 24)\n");

    let (out2, _) = rewrite_swiftui_modifier(
        &out1,
        &ModifierRewriteRequest {
            index: Some(0),
            numeric_value: Some(12.0),
            edge_or_preset: Some(".all".to_string()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(out2, "Text(\"A\").padding(12)\n");
}

#[test]
fn rewrites_font_between_named_preset_and_system_size_with_weight() {
    let src = "Text(\"Title\").font(.headline)\n";
    let (sized, _) = rewrite_swiftui_modifier(
        src,
        &ModifierRewriteRequest {
            index: Some(0),
            numeric_value: Some(22.0),
            edge_or_preset: Some(".bold".to_string()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        sized,
        "Text(\"Title\").font(.system(size: 22, weight: .bold))\n"
    );

    let (preset, _) = rewrite_swiftui_modifier(
        &sized,
        &ModifierRewriteRequest {
            index: Some(0),
            numeric_value: None,
            edge_or_preset: Some(".title2".to_string()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(preset, "Text(\"Title\").font(.title2)\n");
}

#[test]
fn rewrites_frame_width_height_and_alignment_cleanly() {
    let src = "RoundedRectangle(cornerRadius: 8).frame(width: 100, height: 40)\n";
    let (out, _) = rewrite_swiftui_modifier(
        src,
        &ModifierRewriteRequest {
            index: Some(0),
            numeric_value: Some(260.0),
            secondary_value: Some(56.0),
            edge_or_preset: Some(".center".to_string()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        out,
        "RoundedRectangle(cornerRadius: 8).frame(width: 260, height: 56, alignment: .center)\n"
    );
}

#[test]
fn rewrites_opacity_clamped_to_unit_interval_and_corner_radius() {
    let src = "Box().opacity(0.5).cornerRadius(10)\n";
    let (s1, _) = rewrite_swiftui_modifier(
        src,
        &ModifierRewriteRequest {
            index: Some(0),
            numeric_value: Some(1.5),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(s1, "Box().opacity(1).cornerRadius(10)\n");

    let (s2, _) = rewrite_swiftui_modifier(
        &s1,
        &ModifierRewriteRequest {
            index: Some(1),
            numeric_value: Some(18.5),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(s2, "Box().opacity(1).cornerRadius(18.5)\n");
}

#[test]
fn refuses_to_rewrite_expression_arguments_and_reports_the_reason() {
    let src = "Text(\"A\")\n    .padding(compact ? 8 : Theme.gap)\n    .font(.custom(\"Inter\", size: 14))\n    .frame(width: cardWidth, height: 40)\n    .opacity(isOn ? 1 : 0.4)\n    .padding(.top, 8)\n";
    let mods = parse_swiftui_modifiers(src);
    assert_eq!(mods.len(), 5);
    for m in &mods[..4] {
        assert!(!m.rewritable, "{} must not be rewritable", m.raw_text);
        assert!(m
            .rewrite_blocker
            .as_deref()
            .unwrap()
            .contains("not a single literal"));
    }
    assert!(mods[4].rewritable);

    for (idx, req) in [
        (
            0,
            ModifierRewriteRequest {
                index: Some(0),
                numeric_value: Some(20.0),
                ..Default::default()
            },
        ),
        (
            1,
            ModifierRewriteRequest {
                index: Some(1),
                numeric_value: Some(20.0),
                ..Default::default()
            },
        ),
        (
            2,
            ModifierRewriteRequest {
                index: Some(2),
                numeric_value: Some(120.0),
                ..Default::default()
            },
        ),
        (
            3,
            ModifierRewriteRequest {
                index: Some(3),
                numeric_value: Some(0.5),
                ..Default::default()
            },
        ),
    ] {
        let err = rewrite_swiftui_modifier(src, &req).expect_err("expression must be refused");
        let msg = format!("{err:#}");
        assert!(msg.contains("cannot rewrite modifier"), "#{idx}: {msg}");
        assert!(msg.contains(&mods[idx].raw_text), "#{idx}: {msg}");
    }

    // Literal arguments still rewrite precisely.
    let (out, _) = rewrite_swiftui_modifier(
        src,
        &ModifierRewriteRequest {
            index: Some(4),
            numeric_value: Some(12.0),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(out.contains(".padding(.top, 12)"));
    assert!(out.contains(".padding(compact ? 8 : Theme.gap)"));
    assert!(out.contains(".font(.custom(\"Inter\", size: 14))"));
}

#[test]
fn ignores_range_operators_and_floating_point_literals() {
    let src = "let r = 0...10\nlet x = 3.14\n";
    assert!(parse_swiftui_modifiers(src).is_empty());
}

#[test]
fn handles_multiline_modifier_chains_with_inline_comments() {
    let src = "Text(\"Hi\")\n    .padding(\n        /* inline */ 18\n    )\n";
    let mods = parse_swiftui_modifiers(src);
    assert_eq!(mods.len(), 1);
    assert_eq!(mods[0].line, 2);
    assert_eq!(mods[0].numeric_value, Some(18.0));
    assert!(mods[0].rewritable);
}

#[test]
fn handles_multiline_system_font_and_frame_modifiers_with_nested_interpolations() {
    let src = r###"struct DetailCard: View {
    let note = #"raw \#("nested \(")") .padding(999)") tail"#
    var body: some View {
        Text("Count: \("(\(1 + 2)) .opacity(0.1)")")
            .font(
                .system(
                    size: 20, // title size
                    weight: .semibold
                )
            )
            .frame(
                width: 240, /* fixed width */
                height: 64,
                alignment: .leading
            )
    }
}
"###;
    let mods = parse_swiftui_modifiers(src);
    assert_eq!(mods.len(), 2, "mods={mods:#?}");
    assert_eq!(mods[0].kind, ModifierKind::Font);
    assert_eq!(mods[0].numeric_value, Some(20.0));
    assert_eq!(mods[0].edge_or_preset.as_deref(), Some(".semibold"));
    assert!(mods[0].rewritable);

    assert_eq!(mods[1].kind, ModifierKind::Frame);
    assert_eq!(mods[1].numeric_value, Some(240.0));
    assert_eq!(mods[1].secondary_value, Some(64.0));
    assert_eq!(mods[1].edge_or_preset.as_deref(), Some(".leading"));
    assert!(mods[1].rewritable);

    let (rewritten, updated) = rewrite_swiftui_modifier(
        src,
        &ModifierRewriteRequest {
            byte_start: Some(mods[1].byte_start),
            byte_end: Some(mods[1].byte_end),
            numeric_value: Some(300.0),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(updated.numeric_value, Some(300.0));
    assert_eq!(updated.secondary_value, Some(64.0));
    assert!(rewritten.contains(".frame(width: 300, height: 64, alignment: .leading)"));
    assert!(rewritten.contains(r##"raw \#("nested \(")") .padding(999)") tail"##));
}

#[test]
fn accurate_one_based_line_and_column_tracking_across_multibyte_utf8() {
    let src = "// 日本語コメント 🚀\nText(\"🎯\").padding(12)\n";
    let mods = parse_swiftui_modifiers(src);
    assert_eq!(mods.len(), 1);
    assert_eq!(mods[0].line, 2);
    assert_eq!(&src[mods[0].byte_start..mods[0].byte_end], ".padding(12)");
}

#[test]
fn nested_string_interpolations_never_desync_modifier_lexer_or_byte_spans() {
    let src = r###"struct GreetingView: View {
    let raw = #"badge \#(fmt(".opacity(0.11)", fallback: "none")) end"#
    var body: some View {
        Text("Hello \(user.name ?? "Guest .padding(999) \(nested("deep .cornerRadius(77)"))")!")
            .padding(.horizontal, 18)
            .cornerRadius(12)
    }
}
"###;
    let mods = parse_swiftui_modifiers(src);
    assert_eq!(mods.len(), 2, "expected only real modifiers, got {mods:#?}");
    assert_eq!(mods[0].kind, ModifierKind::Padding);
    assert_eq!(mods[0].numeric_value, Some(18.0));
    assert_eq!(
        &src[mods[0].byte_start..mods[0].byte_end],
        ".padding(.horizontal, 18)"
    );
    assert_eq!(mods[1].kind, ModifierKind::CornerRadius);
    assert_eq!(mods[1].numeric_value, Some(12.0));

    let (rewritten, _) = rewrite_swiftui_modifier(
        src,
        &ModifierRewriteRequest {
            byte_start: Some(mods[0].byte_start),
            byte_end: Some(mods[0].byte_end),
            numeric_value: Some(24.0),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(rewritten.contains(".padding(.horizontal, 24)"));
    assert!(rewritten.contains(r#""Guest .padding(999) \(nested("deep .cornerRadius(77)"))""#));
}

#[test]
fn frame_rewriter_preserves_flexible_bounds_max_width_infinity_and_min_height() {
    let src = "Button(\"Continue\") {}\n    .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)\n";
    let mods = parse_swiftui_modifiers(src);
    assert_eq!(mods.len(), 1);
    assert_eq!(mods[0].numeric_value, None);
    assert_eq!(mods[0].secondary_value, Some(44.0));
    assert_eq!(mods[0].edge_or_preset.as_deref(), Some(".leading"));

    let (updated, mod_after) = rewrite_swiftui_modifier(
        src,
        &ModifierRewriteRequest {
            byte_start: Some(mods[0].byte_start),
            byte_end: Some(mods[0].byte_end),
            secondary_value: Some(56.0),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
            updated,
            "Button(\"Continue\") {}\n    .frame(maxWidth: .infinity, minHeight: 56, alignment: .leading)\n"
        );
    assert_eq!(mod_after.secondary_value, Some(56.0));
    assert_eq!(mod_after.edge_or_preset.as_deref(), Some(".leading"));

    // Adding a width slider value on a flexible `.frame(maxWidth: .infinity, ...)` inserts `minWidth:` in SwiftUI order!
    let (with_min_w, _) = rewrite_swiftui_modifier(
        &updated,
        &ModifierRewriteRequest {
            index: Some(0),
            numeric_value: Some(120.0),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
            with_min_w,
            "Button(\"Continue\") {}\n    .frame(minWidth: 120, maxWidth: .infinity, minHeight: 56, alignment: .leading)\n"
        );
}

proptest! {
    #![proptest_config(fast_proptest_config())]

    #[test]
    fn prop_modifier_parser_and_rewriter_roundtrip_and_utf8_safety(
        pad in 0u16..200u16,
        rad in 0u16..80u16,
        op_pct in 0u8..=100u8,
        w in 44u16..500u16,
        h in 44u16..500u16,
        arbitrary_noise in ".{0,256}",
    ) {
        // Never panics on arbitrary Unicode/comment/quote soup
        let _ = parse_swiftui_modifiers(&arbitrary_noise);

        let opacity = f64::from(op_pct) / 100.0;
        let swift = format!(
            "VStack {{\n    // {noise}\n    Text(\"Hello\")\n        .padding({pad})\n        .cornerRadius({rad})\n        .opacity({opacity:.2})\n        .frame(width: {w}, height: {h})\n}}\n",
            noise = arbitrary_noise.replace('\n', " "),
        );
        let parsed = parse_swiftui_modifiers(&swift);
        prop_assert_eq!(parsed.len(), 4);
        for m in &parsed {
            prop_assert_eq!(&swift[m.byte_start..m.byte_end], m.raw_text.as_str());
        }

        let new_pad = f64::from((pad + 8) % 120);
        let (rewritten, mod_after) = rewrite_swiftui_modifier(
            &swift,
            &ModifierRewriteRequest {
                byte_start: Some(parsed[0].byte_start),
                byte_end: Some(parsed[0].byte_end),
                numeric_value: Some(new_pad),
                ..Default::default()
            },
        ).unwrap();
        prop_assert_eq!(mod_after.numeric_value, Some(new_pad));
        prop_assert_eq!(parse_swiftui_modifiers(&rewritten).len(), 4);
    }
}
