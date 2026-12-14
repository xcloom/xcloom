use super::*;

#[test]
fn configuration_names_are_plain_words() {
    for ok in [
        "Debug",
        "Release",
        "Staging",
        "App Store",
        "QA-1",
        "Beta_2",
        "Ré.lease",
    ] {
        assert!(is_valid_configuration_name(ok), "{ok:?}");
    }
    let long = "a".repeat(MAX_CONFIGURATION_NAME_LEN);
    assert!(is_valid_configuration_name(&long));
    for bad in [
        "",
        "-quiet",
        "--derivedDataPath",
        "A=B",
        "OTHER_LDFLAGS=-x",
        "../Release",
        "Rel..ease",
        "a/b",
        "a\\b",
        "Re\nlease",
        "Tab\t",
        &"a".repeat(MAX_CONFIGURATION_NAME_LEN + 1),
    ] {
        assert!(!is_valid_configuration_name(bad), "{bad:?}");
    }
}
