use super::*;

#[test]
fn content_size_accepts_full_names_and_short_forms() {
    assert_eq!(
        parse_content_size("ax-xxxl").unwrap(),
        "accessibility-extra-extra-extra-large"
    );
    assert_eq!(
        parse_content_size("AX_XXXL").unwrap(),
        "accessibility-extra-extra-extra-large"
    );
    assert_eq!(parse_content_size("default").unwrap(), "large");
    assert_eq!(parse_content_size("extra-small").unwrap(), "extra-small");
    assert!(parse_content_size("huge").is_err());
    assert!(parse_appearance("Dark").is_ok());
    assert!(parse_appearance("sepia").is_err());
}

#[test]
fn simctl_ui_args_cover_only_requested_settings() {
    assert!(build_simctl_ui_args("U", &SimUiSettings::default())
        .unwrap()
        .is_empty());
    let args = build_simctl_ui_args(
        "U",
        &SimUiSettings {
            appearance: Some("dark".into()),
            content_size: Some("xxxl".into()),
            increase_contrast: Some(false),
        },
    )
    .unwrap();
    assert_eq!(
        args,
        vec![
            vec!["simctl", "ui", "U", "appearance", "dark"],
            vec![
                "simctl",
                "ui",
                "U",
                "content_size",
                "extra-extra-extra-large"
            ],
            vec!["simctl", "ui", "U", "increase_contrast", "disabled"],
        ]
    );
    assert!(build_simctl_ui_args(
        "U",
        &SimUiSettings {
            content_size: Some("bogus".into()),
            ..Default::default()
        }
    )
    .is_err());
}
