use super::envelope::encode_xdc1_envelope;
use super::*;
use tempfile::TempDir;

fn build_wire_dir_blob(bucket: &str, key: &str, items: &[TarItem]) -> Vec<u8> {
    let tar_bytes = encode_deterministic_tar(items).unwrap();
    let envelope =
        encode_xdc1_envelope(DirectEntryKind::Directory, bucket, key, &tar_bytes).unwrap();
    let inner_sha = hex::encode(Sha256::digest(&envelope));
    encode_blob_batch(&[(inner_sha, envelope)], 1).unwrap()
}

#[cfg(unix)]
#[test]
fn unpack_rejects_chained_symlink_escape_existing_and_dangling_while_allowing_framework_chains() {
    let td = TempDir::new().unwrap();
    let cas_dir = td.path().join("cas");
    fs::create_dir_all(&cas_dir).unwrap();

    // 1. Adversarial chained symlink escape to an existing file outside stage_root:
    //    `a/b/link1 -> ../..` (stage_root)
    //    `a/link2 -> b/link1/../../etc/hosts` (lexically looks like `a/etc/hosts`, actually escapes!)
    let key_escape = "1111111111111111111111111111111111111111111111111111111111111111";
    let wire_escape = build_wire_dir_blob(
        "spm-mod",
        key_escape,
        &[
            TarItem {
                rel_path: "a".into(),
                data: TarItemData::Dir,
            },
            TarItem {
                rel_path: "a/b".into(),
                data: TarItemData::Dir,
            },
            TarItem {
                rel_path: "a/b/link1".into(),
                data: TarItemData::Symlink {
                    target: "../..".into(),
                },
            },
            TarItem {
                rel_path: "a/link2".into(),
                data: TarItemData::Symlink {
                    target: "b/link1/../../../../../../etc/hosts".into(),
                },
            },
        ],
    );
    // Note: lexical validation catches 6 `..`, whereas `b/link1/../../escape` passes lexical
    // validation (`[a] + [b, link1, .., .., escape]` = `a/escape`) while escaping on disk!
    let _ = wire_escape;

    let wire_chained_existing = build_wire_dir_blob(
        "spm-mod",
        key_escape,
        &[
            TarItem {
                rel_path: "a".into(),
                data: TarItemData::Dir,
            },
            TarItem {
                rel_path: "a/b".into(),
                data: TarItemData::Dir,
            },
            TarItem {
                rel_path: "a/b/link1".into(),
                data: TarItemData::Symlink {
                    target: "../..".into(),
                },
            },
            TarItem {
                rel_path: "a/link2".into(),
                data: TarItemData::Symlink {
                    target: "b/link1/../../cas".into(),
                },
            },
        ],
    );
    let err = unpack_direct_cas_entry(
        "spm-mod",
        key_escape,
        &wire_chained_existing,
        None,
        &cas_dir,
    )
    .expect_err("chained symlink escaping stage root must be rejected");
    assert!(
        format!("{err:#}").contains("XCLOOM-DIRECT-CAS-INTEGRITY"),
        "unexpected error: {err:#}"
    );
    assert!(!cas_dir.join("spm-mod").join(key_escape).exists());

    // 2. Dangling chained symlink escape (`b/link1/../../nonexistent-outside`) must also be rejected!
    let key_dangling = "2222222222222222222222222222222222222222222222222222222222222222";
    let wire_dangling = build_wire_dir_blob(
        "spm-mod",
        key_dangling,
        &[
            TarItem {
                rel_path: "a".into(),
                data: TarItemData::Dir,
            },
            TarItem {
                rel_path: "a/b".into(),
                data: TarItemData::Dir,
            },
            TarItem {
                rel_path: "a/b/link1".into(),
                data: TarItemData::Symlink {
                    target: "../..".into(),
                },
            },
            TarItem {
                rel_path: "a/link2".into(),
                data: TarItemData::Symlink {
                    target: "b/link1/../../nonexistent-outside-target".into(),
                },
            },
        ],
    );
    let err_d = unpack_direct_cas_entry("spm-mod", key_dangling, &wire_dangling, None, &cas_dir)
        .expect_err("dangling chained symlink escaping stage root must be rejected");
    assert!(
        format!("{err_d:#}").contains("XCLOOM-DIRECT-CAS-INTEGRITY"),
        "unexpected error: {err_d:#}"
    );
    assert!(!cas_dir.join("spm-mod").join(key_dangling).exists());

    // 3. Legitimate chained Apple framework symlinks (`Foo -> Versions/Current/Foo`, `Current -> A`) pass!
    let key_ok = "3333333333333333333333333333333333333333333333333333333333333333";
    let wire_ok = build_wire_dir_blob(
        "spm-mod",
        key_ok,
        &[
            TarItem {
                rel_path: "Foo.framework".into(),
                data: TarItemData::Dir,
            },
            TarItem {
                rel_path: "Foo.framework/Versions".into(),
                data: TarItemData::Dir,
            },
            TarItem {
                rel_path: "Foo.framework/Versions/A".into(),
                data: TarItemData::Dir,
            },
            TarItem {
                rel_path: "Foo.framework/Versions/A/Foo".into(),
                data: TarItemData::File {
                    executable: false,
                    bytes: b"binary".to_vec(),
                },
            },
            TarItem {
                rel_path: "Foo.framework/Versions/Current".into(),
                data: TarItemData::Symlink { target: "A".into() },
            },
            TarItem {
                rel_path: "Foo.framework/Foo".into(),
                data: TarItemData::Symlink {
                    target: "Versions/Current/Foo".into(),
                },
            },
        ],
    );
    let unpacked = unpack_direct_cas_entry("spm-mod", key_ok, &wire_ok, None, &cas_dir)
        .expect("valid framework unpacks");
    assert_eq!(
        fs::read(unpacked.join("Foo.framework/Foo")).unwrap(),
        b"binary"
    );
}
