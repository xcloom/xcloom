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
