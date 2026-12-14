use super::*;

fn s(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

#[test]
fn inherited_is_dropped_and_references_expand() {
    let m = s(&[
        (
            "PATHS",
            "$(inherited) \"$(SRCROOT)/My Lib\" ${inherited} $(VENDOR) Other",
        ),
        ("SRCROOT", "/P"),
        ("VENDOR", "/V/a /V/b"),
        ("FLAG", "${inherited} \"YES\""),
        ("MODE", "$(inherited)"),
        ("BAD", "$(NOPE)"),
    ]);
    assert_eq!(list(&m, "PATHS"), ["/P/My Lib", "/V/a", "/V/b", "Other"]);
    assert_eq!(scalar(&m, "FLAG").as_deref(), Some("YES"));
    assert_eq!(boolean(&m, "FLAG"), Ok(Some(true)));
    assert_eq!(scalar(&m, "MODE"), None);
    assert_eq!(boolean(&m, "BAD"), Err("$(NOPE)".to_string()));
    assert!(list(&m, "UNSET").is_empty());
    assert_eq!(referenced_vars("$(A)/x/${B}/$(C:lower)"), ["A", "B", "C"]);
    assert!(!has_unresolved("/plain/path"));
}
