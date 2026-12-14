use super::*;
use plist::Dictionary;

fn write_group_metadata(group_dir: &Path, identifier: &str) {
    fs::create_dir_all(group_dir).unwrap();
    let mut dict = Dictionary::new();
    dict.insert(
        "MCMMetadataIdentifier".into(),
        Value::String(identifier.into()),
    );
    Value::Dictionary(dict)
        .to_file_binary(group_dir.join(MCM_METADATA_FILENAME))
        .unwrap();
}

#[test]
fn stages_storekit_configuration_into_group_com_apple_storekit_octane_dir() {
    let td = tempfile::tempdir().unwrap();
    let udid = "00000000-0000-4000-8000-0000000000E5";
    let groups_root = td.path().join(udid).join("data/Containers/Shared/AppGroup");
    write_group_metadata(&groups_root.join("AAAA-OTHER"), "group.com.apple.other");
    let sk_group = groups_root.join("BBBB-STOREKIT");
    write_group_metadata(&sk_group, STOREKIT_APP_GROUP_ID);

    let src = td.path().join("Votive.storekit");
    let payload = br#"{"identifier":"TEST-SK-ID","products":[]}"#;
    fs::write(&src, payload).unwrap();

    let staged = stage_storekit_configuration_at(td.path(), udid, "app.votive.ios", &src)
        .unwrap()
        .expect("expected staged path");
    assert_eq!(
        staged,
        sk_group.join("Documents/Persistence/Octane/app.votive.ios/Configuration.storekit")
    );
    assert_eq!(fs::read(&staged).unwrap(), payload);
    assert!(sk_group
        .join("Documents/Persistence/Octane/app.votive.ios/Assets")
        .is_dir());
}

#[test]
fn returns_none_when_storekit_app_group_is_missing_and_rejects_unsafe_bundle_id() {
    let td = tempfile::tempdir().unwrap();
    let udid = "00000000-0000-4000-8000-0000000000E5";
    let src = td.path().join("App.storekit");
    fs::write(&src, b"{}").unwrap();

    assert_eq!(
        stage_storekit_configuration_at(td.path(), udid, "app.votive.ios", &src).unwrap(),
        None
    );
    assert!(stage_storekit_configuration_at(td.path(), udid, "../escape", &src).is_err());
    assert!(stage_storekit_configuration_at(td.path(), udid, "a/b", &src).is_err());
}

#[test]
fn required_staging_propagates_copy_and_missing_container_errors() {
    let td = tempfile::tempdir().unwrap();
    let udid = "00000000-0000-4000-8000-0000000000E5";
    let src = td.path().join("Demo.storekit");
    fs::write(&src, br#"{"identifier":"OK"}"#).unwrap();

    // Missing `group.com.apple.storekit` container fails closed.
    let missing =
        stage_storekit_configuration_at_required(td.path(), udid, "dev.xcloom.demo", &src)
            .expect_err("missing storekitd container must fail closed");
    assert!(
        format!("{missing:#}").contains("no group.com.apple.storekit container"),
        "{missing:#}"
    );

    // Missing source `.storekit` file propagates underlying error with context.
    let missing_src = td.path().join("Absent.storekit");
    let io_err =
        stage_storekit_configuration_at_required(td.path(), udid, "dev.xcloom.demo", &missing_src)
            .expect_err("unreadable StoreKit source must propagate");
    let io_msg = format!("{io_err:#}");
    assert!(
        io_msg.contains("Absent.storekit") && io_msg.contains("dev.xcloom.demo"),
        "{io_msg}"
    );

    // Once the container exists, required staging returns the written destination path.
    let sk_group = td
        .path()
        .join(udid)
        .join("data/Containers/Shared/AppGroup/BBBB-STOREKIT");
    write_group_metadata(&sk_group, STOREKIT_APP_GROUP_ID);
    let dest = stage_storekit_configuration_at_required(td.path(), udid, "dev.xcloom.demo", &src)
        .expect("staging should succeed once StoreKit container exists");
    assert_eq!(
        dest,
        sk_group.join("Documents/Persistence/Octane/dev.xcloom.demo/Configuration.storekit")
    );
}
