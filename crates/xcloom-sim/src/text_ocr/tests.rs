use super::*;

fn line(text: &str, x: f64, y: f64, w: f64, h: f64) -> OcrLine {
    OcrLine {
        text: text.into(),
        confidence: 1.0,
        x,
        y,
        w,
        h,
    }
}

fn text(label: &str, x: f64, y: f64, w: f64, h: f64) -> ScreenText {
    ScreenText {
        id: "t".into(),
        label: label.into(),
        x,
        y,
        w,
        h,
        is_control: false,
    }
}

#[test]
fn ellipsis_cut_shorter_than_label_is_truncated_and_full_text_fits() {
    let page = OcrPage {
        lines: vec![
            line("Share your Official Pitch Li…", 20.0, 100.0, 300.0, 20.0),
            line("Hear a note.", 40.0, 200.0, 180.0, 30.0),
            line("Hum it home.", 40.0, 232.0, 180.0, 30.0),
            line("15-second Interval Sprint...", 20.0, 300.0, 260.0, 18.0),
        ],
    };
    let cut = read_drawn_text(
        &page,
        &text("Share your Official Pitch License", 16.0, 96.0, 320.0, 28.0),
    );
    assert!(matches!(cut, DrawnText::Truncated { .. }), "{cut:?}");
    // A wrapped label reads as two lines joined in reading order.
    let wrapped = read_drawn_text(
        &page,
        &text("Hear a note.\nHum it home.", 30.0, 195.0, 200.0, 70.0),
    );
    assert_eq!(
        wrapped,
        DrawnText::Fits {
            read: "Hear a note. Hum it home.".into()
        }
    );
    // Three dots count the same as the ellipsis character.
    let dots = read_drawn_text(
        &page,
        &text(
            "15-second Interval Sprint with combo streaks",
            16.0,
            296.0,
            300.0,
            26.0,
        ),
    );
    assert!(matches!(dots, DrawnText::Truncated { .. }), "{dots:?}");
}

#[test]
fn labels_that_end_in_an_ellipsis_or_read_in_full_are_not_truncated() {
    let page = OcrPage {
        lines: vec![
            line("Loading…", 10.0, 10.0, 80.0, 20.0),
            line(
                "Hold inside +15¢ green zone for 0.8s to lock",
                10.0,
                50.0,
                330.0,
                18.0,
            ),
        ],
    };
    assert!(matches!(
        read_drawn_text(&page, &text("Loading…", 8.0, 8.0, 90.0, 24.0)),
        DrawnText::Fits { .. }
    ));
    // OCR misreads "±" as "+"; punctuation is ignored when matching.
    assert!(matches!(
        read_drawn_text(
            &page,
            &text(
                "Hold inside ±15¢ green zone for 0.8s to lock",
                8.0,
                46.0,
                340.0,
                26.0
            )
        ),
        DrawnText::Fits { .. }
    ));
}

#[test]
fn empty_or_foreign_frames_are_unread_with_a_reason() {
    let page = OcrPage {
        lines: vec![line("Home Search Profile", 0.0, 800.0, 400.0, 20.0)],
    };
    let empty = read_drawn_text(&page, &text("Settings", 10.0, 100.0, 100.0, 20.0));
    assert!(
        matches!(&empty, DrawnText::Unread { reason } if reason.contains("no text read")),
        "{empty:?}"
    );
    let foreign = read_drawn_text(&page, &text("Daily Ear Check", 0.0, 795.0, 400.0, 30.0));
    assert!(
        matches!(&foreign, DrawnText::Unread { reason } if reason.contains("Home Search Profile")),
        "{foreign:?}"
    );
}

#[test]
fn chinese_labels_match_and_cut_like_latin_text() {
    let page = OcrPage {
        lines: vec![
            line("每日听力挑战", 10.0, 10.0, 120.0, 20.0),
            line("十五秒音准锁定与快速…", 10.0, 40.0, 200.0, 20.0),
        ],
    };
    assert!(matches!(
        read_drawn_text(&page, &text("每日听力挑战", 8.0, 8.0, 130.0, 24.0)),
        DrawnText::Fits { .. }
    ));
    assert!(matches!(
        read_drawn_text(
            &page,
            &text("十五秒音准锁定与快速音程冲刺", 8.0, 38.0, 210.0, 24.0)
        ),
        DrawnText::Truncated { .. }
    ));
}

#[test]
fn needle_is_seen_covered_or_not_read() {
    let page = OcrPage {
        lines: vec![
            line("Weekly streak: 12 days", 20.0, 100.0, 200.0, 20.0),
            line("Home   Search   Profile", 0.0, 790.0, 402.0, 30.0),
        ],
    };
    assert_eq!(
        find_drawn_text(&page, "streak: 12", 16.0, 96.0, 260.0, 28.0),
        NeedleSighting::Seen
    );
    assert!(matches!(
        find_drawn_text(&page, "Privacy policy", 10.0, 788.0, 380.0, 34.0),
        NeedleSighting::Covered { .. }
    ));
    assert_eq!(
        find_drawn_text(&page, "Terms", 10.0, 400.0, 100.0, 20.0),
        NeedleSighting::NotRead
    );
}

#[test]
fn tool_output_parses_and_reports_failures() {
    let ok = br#"{"ok":true,"width_px":10,"height_px":10,"languages":[],"observations":[{"text":"Hi","confidence":0.9,"x":1,"y":2,"w":3,"h":4}]}"#;
    let page = parse_ocr_tool_output(ok).unwrap();
    assert_eq!(page.lines[0].text, "Hi");
    let err = parse_ocr_tool_output(br#"{"ok":false,"error":"cannot read image"}"#).unwrap_err();
    assert!(err.to_string().contains("cannot read image"), "{err}");
    assert!(parse_ocr_tool_output(b"not json").is_err());
    assert!(read_png_text(b"", 0.0).is_err());
}

/// Vision reads the two sides of one `LabeledContent` / `Form` row as one wide line. Each side
/// is matched by the part of that line that reads as its own label, and only that part decides
/// whether it is cut.
#[test]
fn merged_row_line_matches_each_side_by_its_own_span() {
    let page = OcrPage {
        lines: vec![
            line("Name John Appleseed", 20.0, 100.0, 353.0, 20.0),
            line("Email john.appleseed@exam…", 20.0, 150.0, 353.0, 20.0),
        ],
    };
    let left = read_drawn_text(&page, &text("Name", 20.0, 98.0, 48.0, 24.0));
    assert!(
        matches!(&left, DrawnText::Fits { read } if read == "Name"),
        "{left:?}"
    );
    let right = read_drawn_text(&page, &text("John Appleseed", 250.0, 98.0, 123.0, 24.0));
    assert!(
        matches!(&right, DrawnText::Fits { read } if read == "John Appleseed"),
        "{right:?}"
    );
    // The value is cut; the label next to it on the same line is not.
    let label = read_drawn_text(&page, &text("Email", 20.0, 148.0, 48.0, 24.0));
    assert!(matches!(label, DrawnText::Fits { .. }), "{label:?}");
    let value = read_drawn_text(
        &page,
        &text("john.appleseed@example.com", 200.0, 148.0, 173.0, 24.0),
    );
    assert!(matches!(value, DrawnText::Truncated { .. }), "{value:?}");
}

#[test]
fn row_line_that_only_grazes_a_frame_is_not_matched() {
    // Vertical overlap under half the shorter height: a neighbouring row, not this one.
    let page = OcrPage {
        lines: vec![line("Name John Appleseed", 20.0, 100.0, 353.0, 20.0)],
    };
    let below = read_drawn_text(&page, &text("Name", 20.0, 115.0, 48.0, 24.0));
    assert!(below.is_unread(), "{below:?}");
}

#[test]
fn screenshot_scale_requires_matching_axes() {
    let cases: [(u32, u32, f64, f64, Option<f64>); 5] = [
        (1179, 2556, 393.0, 852.0, Some(3.0)),
        (750, 1334, 375.0, 667.0, Some(2.0)),
        // Landscape PNG for a portrait viewport: x says 6.5, y says 1.38.
        (2556, 1179, 393.0, 852.0, None),
        (1179, 2556, 0.0, 852.0, None),
        (1179, 2556, 393.0, 0.0, None),
    ];
    for (pw, ph, vw, vh, want) in cases {
        let got = screenshot_scale(pw, ph, vw, vh);
        match want {
            Some(s) => assert!(
                matches!(got, Ok(v) if (v - s).abs() < 1e-9),
                "{pw}x{ph} on {vw}x{vh}: {got:?}"
            ),
            None => assert!(got.is_err(), "{pw}x{ph} on {vw}x{vh}: {got:?}"),
        }
    }
    let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".to_vec();
    png.extend_from_slice(&2556u32.to_be_bytes());
    png.extend_from_slice(&1179u32.to_be_bytes());
    let ocr = ScreenOcr::read_screenshot(&png, 393.0, 852.0);
    assert!(
        matches!(&ocr, ScreenOcr::Unavailable(why) if why.contains("orientation")),
        "{ocr:?}"
    );
}

/// A 400 pt wide row line at y 100..120; the frames below sit away from its center and share
/// little of its area, so only the same-row rule can match them.
fn row_line_page() -> OcrPage {
    OcrPage {
        lines: vec![line("Name John Appleseed", 0.0, 100.0, 400.0, 20.0)],
    }
}

#[test]
fn same_row_needs_vertical_overlap_of_half_the_shorter_height_below() {
    // Shorter height is the line's 20 pt; 9.9 pt of overlap is under half of it.
    assert!(lines_in_frame(&row_line_page(), 300.0, 110.1, 40.0, 24.0).is_empty());
}

#[test]
fn same_row_matches_at_exactly_half_the_shorter_height() {
    assert_eq!(
        lines_in_frame(&row_line_page(), 300.0, 110.0, 40.0, 24.0).len(),
        1
    );
}

#[test]
fn same_row_needs_horizontal_overlap_of_half_the_frame_width_below() {
    // A 40 pt frame starting at x 380.1 shares 19.9 pt with the line (half is 20).
    assert!(lines_in_frame(&row_line_page(), 380.1, 100.0, 40.0, 20.0).is_empty());
}

#[test]
fn same_row_matches_at_exactly_half_the_frame_width() {
    assert_eq!(
        lines_in_frame(&row_line_page(), 380.0, 100.0, 40.0, 20.0).len(),
        1
    );
}

/// One wide line holding both sides of a row, and the frame of the side `label` names.
fn side_of_row(line_text: &str, label: &str, x: f64, w: f64) -> DrawnText {
    let page = OcrPage {
        lines: vec![line(line_text, 0.0, 100.0, 400.0, 20.0)],
    };
    read_drawn_text(&page, &text(label, x, 98.0, w, 24.0))
}

#[test]
fn row_span_of_cjk_text_without_spaces_is_split_on_char_boundaries() {
    let drawn = side_of_row("你好世界", "你好", 0.0, 60.0);
    assert!(
        matches!(&drawn, DrawnText::Fits { read } if read == "你好"),
        "{drawn:?}"
    );
}

#[test]
fn row_span_of_cjk_words_is_split_on_char_boundaries() {
    let drawn = side_of_row("地址 北京市", "北京市", 300.0, 100.0);
    assert!(
        matches!(&drawn, DrawnText::Fits { read } if read == "北京市"),
        "{drawn:?}"
    );
}

#[test]
fn row_span_of_arabic_text_is_split_on_char_boundaries() {
    let drawn = side_of_row("الاسم محمد علي", "الاسم", 300.0, 100.0);
    assert!(
        matches!(&drawn, DrawnText::Fits { read } if read == "الاسم"),
        "{drawn:?}"
    );
}

#[test]
fn row_span_next_to_an_emoji_is_split_on_char_boundaries() {
    let drawn = side_of_row("Status 🚀 Launch ready", "Launch ready", 250.0, 150.0);
    assert!(
        matches!(&drawn, DrawnText::Fits { read } if read == "Launch ready"),
        "{drawn:?}"
    );
}

#[test]
fn row_span_ending_in_the_ellipsis_character_is_cut() {
    let drawn = side_of_row("Contact Email a…", "Email address", 200.0, 200.0);
    assert!(
        matches!(&drawn, DrawnText::Truncated { read } if read == "Email a…"),
        "{drawn:?}"
    );
}

#[test]
fn row_span_keeps_trailing_ascii_dots_after_cjk_text() {
    let drawn = side_of_row(
        "地址北京市朝阳区...",
        "北京市朝阳区建国路八十八号",
        100.0,
        300.0,
    );
    assert!(
        matches!(&drawn, DrawnText::Truncated { read } if read.ends_with("...")),
        "{drawn:?}"
    );
}

#[test]
fn a_zero_height_line_or_frame_never_shares_a_row() {
    // A line with no height 500 pt below the frame, and a frame with no height.
    let flat = OcrPage {
        lines: vec![line("Footer", 0.0, 600.0, 400.0, 0.0)],
    };
    assert!(lines_in_frame(&flat, 0.0, 100.0, 400.0, 20.0).is_empty());
    let page = OcrPage {
        lines: vec![line("Footer", 0.0, 600.0, 400.0, 20.0)],
    };
    assert!(lines_in_frame(&page, 0.0, 100.0, 400.0, 0.0).is_empty());
}

#[test]
fn reading_order_is_a_total_order_on_a_staircase_of_rows() {
    // Each line is on the same row as its neighbours (9 pt apart, 20 pt tall) but not as the
    // next one down: pairwise "same row" is not transitive.
    let lines: Vec<OcrLine> = (0..48)
        .map(|i| {
            line(
                &format!("w{i}"),
                1000.0 - 10.0 * i as f64,
                9.0 * i as f64,
                8.0,
                20.0,
            )
        })
        .collect();
    let page = OcrPage {
        lines: lines.clone(),
    };
    let got: Vec<&str> = lines_in_frame(&page, 0.0, 0.0, 2000.0, 2000.0)
        .iter()
        .map(|l| l.text.as_str())
        .collect();
    // Rows start at the top line and take the next line while it is within half a height of
    // the row's first line: pairs (0,1), (2,3), ... each read left to right.
    let want: Vec<String> = (0..24)
        .flat_map(|r| [format!("w{}", 2 * r + 1), format!("w{}", 2 * r)])
        .collect();
    assert_eq!(got, want);
}
