use super::*;

fn el(r: &str, role: &str, id: &str, value: &str, y: f64) -> UiElementNode {
    UiElementNode {
        ref_id: r.into(),
        role: role.into(),
        identifier: id.into(),
        label: String::new(),
        value: value.into(),
        enabled: true,
        focused: false,
        selected: false,
        x: 20.0,
        y,
        width: 300.0,
        height: 40.0,
        depth: 1,
    }
}

fn snap(elements: Vec<UiElementNode>) -> UiTreeSnapshot {
    UiTreeSnapshot {
        udid: "SIM-1".into(),
        viewport_width: 402.0,
        viewport_height: 874.0,
        element_count: elements.len(),
        elements,
    }
}

fn target(selector: &str, before_tap: &UiTreeSnapshot) -> TypeTarget {
    TypeTarget::resolve(selector, Some(before_tap))
}

fn form(note: &str, keyboard: bool) -> UiTreeSnapshot {
    let mut els = vec![
        el("e1", "TextField", "name-field", "Full name", 100.0),
        el("e2", "TextArea", "note-editor", note, 200.0),
    ];
    if keyboard {
        els.push(el("e3", "Button", "space", "", 760.0));
    }
    snap(els)
}

#[test]
fn text_in_the_target_field_passes() {
    let pre = form("", true);
    let post = form("Hello from the test", true);
    let ok = verify_typed_text(
        Some(&pre),
        &post,
        Some(&target("id:note-editor", &pre)),
        "Hello from the test",
        None,
    )
    .unwrap();
    assert!(ok.contains("note-editor"), "{ok}");
    // A trailing newline is a submit key, not part of the value.
    assert!(verify_typed_text(Some(&pre), &post, None, "Hello from the test\n", None).is_ok());
}

#[test]
fn pinyin_composition_fails_with_the_field_value() {
    let pre = form("", true);
    let post = form("Hel\u{2006}lo\u{2006}from", true);
    let err = verify_typed_text(
        Some(&pre),
        &post,
        Some(&target("id:note-editor", &pre)),
        "Hello from the test",
        Some(&KeyboardMode::Recorded(
            "zh_Hans-Pinyin@sw=Pinyin-Simplified;hw=Automatic".into(),
        )),
    )
    .unwrap_err();
    assert!(err.contains("uncommitted input-method text"), "{err}");
    assert!(err.contains("zh_Hans-Pinyin"), "{err}");
    // Converted text (no separators) is caught the same way without --target.
    let post = form("Hello定投test", true);
    let err = verify_typed_text(Some(&pre), &post, None, "Hello from the test", None).unwrap_err();
    assert!(err.contains("now reads \"Hello定投test\""), "{err}");
}

#[test]
fn no_focused_field_fails() {
    let pre = form("", false);
    let err = verify_typed_text(Some(&pre), &pre, None, "Hello there", None).unwrap_err();
    assert!(err.contains("no text field has keyboard focus"), "{err}");
    let empty = snap(vec![el("e1", "Button", "go", "", 100.0)]);
    let err = verify_typed_text(Some(&empty), &empty, None, "Hello", None).unwrap_err();
    assert!(err.contains("no text field is on screen"), "{err}");
    let with_keyboard = form("", true);
    let err =
        verify_typed_text(Some(&with_keyboard), &with_keyboard, None, "Hello", None).unwrap_err();
    assert!(err.contains("key events were not delivered"), "{err}");
}

#[test]
fn unchanged_target_field_fails() {
    let pre = form("draft", true);
    let err = verify_typed_text(
        Some(&pre),
        &pre,
        Some(&target("id:note-editor", &pre)),
        "more",
        None,
    )
    .unwrap_err();
    assert!(err.contains("value is unchanged (\"draft\")"), "{err}");
    let err = verify_typed_text(
        Some(&pre),
        &pre,
        Some(&target("id:missing", &pre)),
        "more",
        None,
    )
    .unwrap_err();
    assert!(
        err.contains("cannot read back") && err.contains("`id:missing`"),
        "{err}"
    );
}

#[test]
fn repeated_text_and_secure_fields_count_new_input() {
    // The value already held the text once; typing it again must add another copy.
    let pre = form("ok", true);
    assert!(verify_typed_text(
        Some(&pre),
        &pre,
        Some(&target("id:note-editor", &pre)),
        "ok",
        None
    )
    .is_err());
    let post = form("okok", true);
    assert!(verify_typed_text(
        Some(&pre),
        &post,
        Some(&target("id:note-editor", &pre)),
        "ok",
        None
    )
    .is_ok());

    let secure_pre = snap(vec![el("e1", "SecureTextField", "pw", "", 100.0)]);
    let secure_post = snap(vec![el("e1", "SecureTextField", "pw", "••••••", 100.0)]);
    assert!(verify_typed_text(
        Some(&secure_pre),
        &secure_post,
        Some(&target("id:pw", &secure_pre)),
        "s3cret",
        None
    )
    .is_ok());
}

#[test]
fn composing_modes_are_refused_only_for_latin_letters() {
    let pinyin = "zh_Hans-Pinyin@sw=Pinyin-Simplified;hw=Automatic";
    assert!(input_mode_composes(pinyin));
    assert!(input_mode_composes("ja_JP-Kana@sw=Kana;hw=Automatic"));
    assert!(input_mode_composes("ko_KR@sw=Korean;hw=Automatic"));
    assert!(!input_mode_composes("en_US@sw=QWERTY;hw=Automatic"));
    assert!(!input_mode_composes("fr_FR@sw=AZERTY;hw=Automatic"));
    let recorded = KeyboardMode::Recorded(pinyin.into());
    let msg = composing_input_mode_refusal(Some(&recorded), "Hello from the test").unwrap();
    assert!(
        msg.starts_with("refusing to type") && msg.contains(pinyin),
        "{msg}"
    );
    assert!(composing_input_mode_refusal(Some(&recorded), "123456").is_none());
    assert!(composing_input_mode_refusal(None, "abc").is_none());
    let latin = KeyboardMode::Recorded("en_US@sw=QWERTY".into());
    assert!(composing_input_mode_refusal(Some(&latin), "abc").is_none());
}

#[test]
fn a_new_simulator_without_a_recorded_keyboard_is_judged_by_its_language() {
    // `defaults read .GlobalPreferences AppleLanguages` on a new simulator; quoted or not.
    let langs = "(\n    \"zh-Hans\",\n    en\n)\n";
    assert_eq!(first_defaults_array_item(langs).as_deref(), Some("zh-Hans"));
    assert_eq!(
        first_defaults_array_item("(\n    en,\n    \"zh-Hans\"\n)").as_deref(),
        Some("en")
    );
    assert_eq!(first_defaults_array_item("()"), None);
    let chinese = KeyboardMode::LanguageDefault("zh-Hans".into());
    let msg = composing_input_mode_refusal(Some(&chinese), "maple").unwrap();
    assert!(
        msg.contains("not recorded a keyboard yet") && msg.contains("zh-Hans"),
        "{msg}"
    );
    let english = KeyboardMode::LanguageDefault("en".into());
    assert!(composing_input_mode_refusal(Some(&english), "maple").is_none());
}

fn search_field(r: &str, label: &str, y: f64, value: &str) -> UiElementNode {
    UiElementNode {
        label: label.into(),
        width: 315.0,
        ..el(r, "TextField", "", value, y)
    }
}

#[test]
fn a_field_that_moves_and_renumbers_on_focus_is_read_back() {
    // Before the tap the search field is @e8 below the title; focusing moves it into the
    // navigation bar, drops its placeholder label and renumbers it @e3.
    let before_tap = snap(vec![
        el("e1", "Heading", "", "", 120.0),
        el("e2", "Button", "settings", "", 66.0),
        el("e3", "Button", "add", "", 66.0),
        el("e4", "StaticText", "", "", 200.0),
        el("e5", "StaticText", "", "", 220.0),
        el("e6", "StaticText", "", "", 240.0),
        el("e7", "StaticText", "", "", 260.0),
        search_field("e8", "Search items", 168.0, ""),
    ]);
    let focused = |value: &str| {
        snap(vec![
            el("e1", "Group", "", "", 62.0),
            el("e2", "Button", "close", "", 62.0),
            search_field("e3", "", 62.0, value),
            el("e4", "Button", "space", "", 760.0),
        ])
    };
    let t = TypeTarget::resolve("@e8", Some(&before_tap));
    assert_eq!(t.field.as_ref().map(|f| f.ref_id.as_str()), Some("e8"));
    let ok = verify_typed_text(
        Some(&focused("")),
        &focused("maple"),
        Some(&t),
        "maple",
        None,
    )
    .unwrap();
    assert!(ok.contains("now holds the text"), "{ok}");
    // Without the tree from before the tap, a ref still reads back the only text field.
    let bare = TypeTarget::resolve("@e8", None);
    assert!(verify_typed_text(
        Some(&focused("")),
        &focused("maple"),
        Some(&bare),
        "maple",
        None
    )
    .is_ok());
    // Two text fields and nothing that tells them apart: refuse to guess.
    let mut two = focused("maple");
    two.elements.push(UiElementNode {
        role: "SearchField".into(),
        ..search_field("e5", "", 300.0, "maple")
    });
    two.elements.push(search_field("e6", "", 400.0, ""));
    let err = verify_typed_text(None, &two, Some(&t), "maple", None).unwrap_err();
    assert!(
        err.contains("cannot read back") && err.contains("`@e8` ([e8] TextField"),
        "{err}"
    );
}
