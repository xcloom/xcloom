use super::*;

#[test]
fn header_paths_of_flat_and_versioned_frameworks() {
    for (rel, header) in [
        ("Headers/A.h", true),
        ("PrivateHeaders/B.h", true),
        ("Versions/A/Headers/A.h", true),
        ("Modules/module.modulemap", true),
        ("Versions/A/Modules/K.swiftmodule/x.swiftinterface", true),
        ("Versions/A/A", false),
        ("Resources/Headers/x", false),
        ("A", false),
    ] {
        assert_eq!(is_framework_header_rel(rel), header, "{rel}");
    }
    assert_eq!(
        disk_path(Path::new("/A.app"), "Contents/Frameworks/x").as_deref(),
        Some(Path::new("/A.app/Contents/Frameworks/x"))
    );
    assert!(disk_path(Path::new("/A.app"), "../x").is_none());
    assert!(disk_path(Path::new("/A.app"), "").is_none());
}

#[test]
fn copies_again_only_when_the_content_changes_and_drops_headers() {
    let td = tempfile::tempdir().unwrap();
    let fw = td.path().join("src/Kit.framework");
    fs::create_dir_all(fw.join("Versions/A/Headers")).unwrap();
    fs::write(fw.join("Versions/A/Kit"), "bin").unwrap();
    fs::write(fw.join("Versions/A/Headers/Kit.h"), "h").unwrap();
    std::os::unix::fs::symlink("Versions/A/Headers", fw.join("Headers")).unwrap();
    let item = PbxCopyFile {
        src: fw.clone(),
        bundle_dir: "Contents/Frameworks".into(),
        code_sign_on_copy: true,
        remove_headers_on_copy: true,
    };
    let app = td.path().join("A.app");
    let dst = app.join(bundle_rel(&item).unwrap());
    let cache = StatHashCache::load(&td.path().join("cache"));

    let first = apply(&item, &dst, None, &cache).unwrap();
    assert!(first.copied);
    assert!(dst.join("Versions/A/Kit").is_file());
    assert!(!dst.join("Versions/A/Headers").exists());
    assert!(fs::symlink_metadata(dst.join("Headers")).is_err());

    let again = apply(&item, &dst, Some(&first.digest), &cache).unwrap();
    assert!(!again.copied);
    assert_eq!(again.digest, first.digest);

    // A header edit does not change what is copied; a binary edit does.
    fs::write(fw.join("Versions/A/Headers/Kit.h"), "h2").unwrap();
    assert!(
        !apply(&item, &dst, Some(&first.digest), &cache)
            .unwrap()
            .copied
    );
    fs::write(fw.join("Versions/A/Kit"), "bin2").unwrap();
    let edited = apply(&item, &dst, Some(&first.digest), &cache).unwrap();
    assert!(edited.copied);
    assert_eq!(fs::read(dst.join("Versions/A/Kit")).unwrap(), b"bin2");
}
