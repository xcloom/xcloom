use super::closest_name;

#[test]
fn closest_name_prefers_small_edits_and_containment() {
    let valid = ["method", "target", "simulator_precheck"];
    assert_eq!(closest_name("metod", valid), Some("method"));
    assert_eq!(closest_name("simulator", valid), Some("simulator_precheck"));
    assert_eq!(closest_name("qqqqqqqq", valid), None);
}

#[test]
fn closest_name_breaks_ties_alphabetically() {
    assert_eq!(closest_name("ab", ["ac", "aa"]), Some("aa"));
}
