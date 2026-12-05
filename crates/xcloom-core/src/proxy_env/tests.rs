use super::*;

fn sys(entries: &[&str]) -> Vec<String> {
    entries.iter().map(|s| s.to_string()).collect()
}

#[test]
fn without_no_proxy_the_system_bypass_list_and_loopback_are_used() {
    let got = merged_no_proxy(
        None,
        &sys(&["192.168.0.0/16", "*.local", "<local>", "corp.example", " "]),
    )
    .unwrap();
    assert_eq!(
        got,
        "192.168.0.0/16,.local,corp.example,localhost,127.0.0.1,::1"
    );
    assert_eq!(
        merged_no_proxy(Some("  "), &[]).unwrap(),
        "localhost,127.0.0.1,::1"
    );
}

#[test]
fn an_existing_no_proxy_is_kept_and_only_missing_loopback_names_are_added() {
    assert_eq!(
        merged_no_proxy(Some("example.com, 127.0.0.1"), &sys(&["ignored.example"])).unwrap(),
        "example.com,127.0.0.1,localhost,::1"
    );
    assert_eq!(
        merged_no_proxy(Some("LOCALHOST,127.0.0.1,::1,.local"), &[]),
        None
    );
}
