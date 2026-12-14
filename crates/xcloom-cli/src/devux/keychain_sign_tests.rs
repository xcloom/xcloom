use super::*;

#[test]
fn annotate_keychain_codesign_error_surfaces_locked_keychain_remediation() {
    let raw = anyhow::anyhow!(
        "/usr/bin/codesign failed on MyApp.app: errSecInternalComponent / User interaction is not allowed."
    );
    let annotated = annotate_keychain_codesign_error(raw);
    let msg = format!("{annotated:#}");
    assert!(msg.contains("security unlock-keychain"), "{msg}");
    assert!(msg.contains("xcloom sign import-keychain"), "{msg}");

    let unrelated = anyhow::anyhow!("missing bundle executable");
    let unchanged = format!("{:#}", annotate_keychain_codesign_error(unrelated));
    assert_eq!(unchanged, "missing bundle executable");
}
