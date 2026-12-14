use super::*;
use std::fs;

#[test]
fn sim_boot_and_lease_honor_repo_config_sim_defaults() {
    let td = tempfile::tempdir().unwrap();
    fs::write(
        td.path().join(".xcloom.json"),
        r#"{"sim":{"device_type":"iphone-duo","runtime":"27.3","min_os":"27.0","stock":true}}"#,
    )
    .unwrap();

    assert_eq!(
        resolve_sim_boot_with_repo_defaults("", false, td.path()),
        ("iphone-duo".to_string(), true)
    );
    assert_eq!(
        resolve_sim_boot_with_repo_defaults("UDID-123", false, td.path()),
        ("UDID-123".to_string(), true)
    );
    assert_eq!(
        resolve_sim_lease_with_repo_defaults("iPhone", None, None, false, td.path()),
        (
            "iphone-duo".to_string(),
            Some("27.3".to_string()),
            Some("27.0".to_string()),
            true,
        )
    );
    assert_eq!(
        resolve_sim_lease_with_repo_defaults(
            "iPad Pro",
            Some("26.2".into()),
            None,
            false,
            td.path()
        ),
        (
            "iPad Pro".to_string(),
            Some("26.2".to_string()),
            Some("27.0".to_string()),
            true,
        )
    );
}
