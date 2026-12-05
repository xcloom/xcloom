use super::store::{
    legacy_flat_store_pending, read_team_manifest, scan_cached_team_ids, TeamManifestRead,
};
use std::fs;

// `xcloom doctor` and Keychain discovery read the store through these and must leave a legacy
// flat store and a corrupt team manifest exactly as they found them.
#[test]
fn read_only_store_helpers_never_migrate_or_quarantine() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = tmp.path().join("store");
    fs::create_dir_all(cache.join("TEAMA00001")).unwrap();
    let legacy = cache.join("manifest.json");
    fs::write(&legacy, r#"{"certs": [], "profiles": {}}"#).unwrap();
    let corrupt = cache.join("TEAMA00001/manifest.json");
    fs::write(&corrupt, "{not json").unwrap();

    assert!(legacy_flat_store_pending(&cache));
    assert_eq!(scan_cached_team_ids(&cache).unwrap(), ["TEAMA00001"]);
    assert!(legacy.is_file(), "scanning must not migrate the flat store");

    match read_team_manifest(&cache, "TEAMA00001").unwrap() {
        TeamManifestRead::Corrupt(path, _) => assert_eq!(path, corrupt),
        other => panic!("expected a corrupt manifest, got {other:?}"),
    }
    let names: Vec<String> = fs::read_dir(cache.join("TEAMA00001"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, ["manifest.json"], "nothing is moved aside");
    assert!(matches!(
        read_team_manifest(&cache, "TEAMB00002").unwrap(),
        TeamManifestRead::Missing
    ));
    assert!(!legacy_flat_store_pending(tmp.path()));
}
