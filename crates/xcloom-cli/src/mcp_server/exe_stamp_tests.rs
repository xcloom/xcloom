use super::*;

#[test]
fn unchanged_executable_has_no_warning() {
    let td = tempfile::tempdir().unwrap();
    let exe = td.path().join("xcloom");
    std::fs::write(&exe, b"v1").unwrap();
    let started = ExeStamp::of(&exe).unwrap();
    assert_eq!(stale_warning(&exe, &started), None);
}

#[test]
fn replaced_or_removed_executable_warns_to_restart() {
    let td = tempfile::tempdir().unwrap();
    let exe = td.path().join("xcloom");
    std::fs::write(&exe, b"v1").unwrap();
    let started = ExeStamp::of(&exe).unwrap();

    // An installer writes the new binary next to the old one and renames it into place.
    let staged = td.path().join("xcloom.new");
    std::fs::write(&staged, b"v1").unwrap();
    std::fs::rename(&staged, &exe).unwrap();
    let warning = stale_warning(&exe, &started).expect("new inode must warn");
    assert!(warning.contains("was replaced"), "{warning}");
    assert!(warning.contains("Restart the MCP server"), "{warning}");

    std::fs::remove_file(&exe).unwrap();
    let warning = stale_warning(&exe, &started).expect("missing file must warn");
    assert!(warning.contains("was removed or moved"), "{warning}");
}
