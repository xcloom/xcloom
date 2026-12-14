use super::compare::discover_all_apps_and_extensions_under;
use super::{
    diff_ipas, diff_xcarchives, unpack_ipa_confined, unpack_ipa_confined_with_limits,
    ArchiveDiffOptions, DEFAULT_MAX_IPA_ENTRIES, MAX_IPA_SINGLE_ENTRY_BYTES,
    MAX_IPA_TOTAL_UNPACK_BYTES, NORMALIZATION_RULES,
};
use crate::unzip::{unpack_zip_confined_impl, ZipUnpackMode};
use plist::{Dictionary, Value as PlistValue};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

#[test]
fn diff_ipas_accepts_two_app_directories_and_names_bad_inputs() {
    let tmp = tempfile::tempdir().unwrap();
    let app = |name: &str, body: &[u8]| {
        let dir = tmp.path().join(name).join("Demo.app");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("payload.txt"), body).unwrap();
        dir
    };
    let (a, b, c) = (app("a", b"same"), app("b", b"same"), app("c", b"changed"));
    let opts = ArchiveDiffOptions::default();
    assert!(diff_ipas(&a, &b, &opts).unwrap().equivalent);
    assert!(!diff_ipas(&a, &c, &opts).unwrap().equivalent);

    let plain = tmp.path().join("plain");
    fs::create_dir_all(&plain).unwrap();
    let err = format!("{:#}", diff_ipas(&plain, &a, &opts).unwrap_err());
    assert!(
        err.contains("is a directory, not an .ipa file or an .app bundle"),
        "{err}"
    );
    let ipa = tmp.path().join("Demo.ipa");
    fs::write(&ipa, b"PK").unwrap();
    let err = format!("{:#}", diff_ipas(&ipa, &a, &opts).unwrap_err());
    assert!(err.contains("not one of each"), "{err}");
    let err = format!(
        "{:#}",
        diff_ipas(&tmp.path().join("missing.ipa"), &ipa, &opts).unwrap_err()
    );
    assert!(err.contains("lhs input does not exist"), "{err}");
}

#[test]
fn strings_resources_are_compared_by_parsed_value() {
    let tmp = tempfile::tempdir().unwrap();
    let app = |name: &str, entries: &[(&str, &str)], text: &[u8]| {
        let dir = tmp.path().join(name).join("Demo.app");
        let lproj = dir.join("en.lproj");
        fs::create_dir_all(&lproj).unwrap();
        let mut dict = Dictionary::new();
        for (k, v) in entries {
            dict.insert((*k).into(), PlistValue::String((*v).into()));
        }
        write_plist_with_format(
            &lproj.join("Localizable.strings"),
            &dict,
            PlistFormat::Binary,
        )
        .unwrap();
        fs::write(lproj.join("Legacy.strings"), text).unwrap();
        dir
    };
    let text = b"\"greeting\" = \"Hello\";\n";
    let a = app("a", &[("greeting", "Hello"), ("farewell", "Bye")], text);
    let reordered = app("b", &[("farewell", "Bye"), ("greeting", "Hello")], text);
    let changed = app("c", &[("greeting", "Hello"), ("farewell", "Later")], text);
    let text_changed = app(
        "d",
        &[("greeting", "Hello"), ("farewell", "Bye")],
        b"\"greeting\" = \"Hi\";\n",
    );
    let opts = ArchiveDiffOptions::default();

    let rep = diff_ipas(&a, &reordered, &opts).unwrap();
    assert!(rep.equivalent, "{:?}", rep.mismatches);
    let n = rep
        .normalized
        .iter()
        .find(|n| n.path.ends_with("Localizable.strings"))
        .unwrap();
    assert_eq!(n.kind, "plist_serialization");
    assert!(
        n.detail.contains("compared as parsed plist values"),
        "{}",
        n.detail
    );
    assert_eq!(rep.summary["plist_resources_compared_as_parsed_values"], 1);
    assert!(rep.summary["comparison_methods"]
        .as_array()
        .unwrap()
        .iter()
        .any(|m| m["files"].as_str().unwrap().contains(".strings")));

    let rep = diff_ipas(&a, &changed, &opts).unwrap();
    assert!(!rep.equivalent);
    let m = &rep.mismatches[0];
    assert_eq!(m.category, "plist_resource");
    assert!(m.detail.contains("'farewell'"), "{}", m.detail);

    let rep = diff_ipas(&a, &text_changed, &opts).unwrap();
    assert!(!rep.equivalent);
    let m = &rep.mismatches[0];
    assert!(m.path.ends_with("Legacy.strings"));
    assert!(m.detail.contains("compared as bytes"), "{}", m.detail);
}
#[cfg(feature = "oracle-tests")]
use crate::zip_parallel::pack_directory_to_ipa_zip;
use xcloom_core::plist_ext::{write_plist_with_format, PlistFormat};
use xcloom_sign::{sign_app_tree_pure, SigningMaterial};

fn synth_macho_with_uuid_and_minos(cputype: u32, uuid: [u8; 16], minos_packed: u32) -> Vec<u8> {
    let mut bin = vec![0u8; 0x8000];
    let ncmds: u32 = 4; // __TEXT + __LINKEDIT + LC_UUID + LC_BUILD_VERSION
    let sizeofcmds: u32 = 152 + 72 + 24 + 24;
    bin[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    bin[4..8].copy_from_slice(&cputype.to_le_bytes());
    bin[12..16].copy_from_slice(&2u32.to_le_bytes());
    bin[16..20].copy_from_slice(&ncmds.to_le_bytes());
    bin[20..24].copy_from_slice(&sizeofcmds.to_le_bytes());
    bin[24..28].copy_from_slice(&0x0020_0085u32.to_le_bytes());

    let c0 = 32usize;
    bin[c0..c0 + 4].copy_from_slice(&0x19u32.to_le_bytes());
    bin[c0 + 4..c0 + 8].copy_from_slice(&152u32.to_le_bytes());
    bin[c0 + 8..c0 + 14].copy_from_slice(b"__TEXT");
    bin[c0 + 24..c0 + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    bin[c0 + 32..c0 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c0 + 48..c0 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c0 + 56..c0 + 60].copy_from_slice(&5u32.to_le_bytes());
    bin[c0 + 60..c0 + 64].copy_from_slice(&5u32.to_le_bytes());
    bin[c0 + 64..c0 + 68].copy_from_slice(&1u32.to_le_bytes());

    let s0 = c0 + 72;
    bin[s0..s0 + 6].copy_from_slice(b"__text");
    bin[s0 + 16..s0 + 22].copy_from_slice(b"__TEXT");
    bin[s0 + 32..s0 + 40].copy_from_slice(&0x1_0000_1000u64.to_le_bytes());
    bin[s0 + 40..s0 + 48].copy_from_slice(&4u64.to_le_bytes());
    bin[s0 + 48..s0 + 52].copy_from_slice(&0x1000u32.to_le_bytes());
    bin[s0 + 52..s0 + 56].copy_from_slice(&2u32.to_le_bytes());
    bin[s0 + 64..s0 + 68].copy_from_slice(&0x8000_0400u32.to_le_bytes());
    bin[0x1000..0x1004].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());

    let c1 = 184usize;
    bin[c1..c1 + 4].copy_from_slice(&0x19u32.to_le_bytes());
    bin[c1 + 4..c1 + 8].copy_from_slice(&72u32.to_le_bytes());
    bin[c1 + 8..c1 + 18].copy_from_slice(b"__LINKEDIT");
    bin[c1 + 24..c1 + 32].copy_from_slice(&0x1_0000_4000u64.to_le_bytes());
    bin[c1 + 32..c1 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c1 + 40..c1 + 48].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c1 + 48..c1 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c1 + 56..c1 + 60].copy_from_slice(&1u32.to_le_bytes());
    bin[c1 + 60..c1 + 64].copy_from_slice(&1u32.to_le_bytes());

    // LC_UUID = 0x1b (24 bytes)
    let c2 = 256usize;
    bin[c2..c2 + 4].copy_from_slice(&0x1bu32.to_le_bytes());
    bin[c2 + 4..c2 + 8].copy_from_slice(&24u32.to_le_bytes());
    bin[c2 + 8..c2 + 24].copy_from_slice(&uuid);

    // LC_BUILD_VERSION = 0x32 (24 bytes): PLATFORM_IOS = 2
    let c3 = 280usize;
    bin[c3..c3 + 4].copy_from_slice(&0x32u32.to_le_bytes());
    bin[c3 + 4..c3 + 8].copy_from_slice(&24u32.to_le_bytes());
    bin[c3 + 8..c3 + 12].copy_from_slice(&2u32.to_le_bytes());
    bin[c3 + 12..c3 + 16].copy_from_slice(&minos_packed.to_le_bytes());
    bin[c3 + 16..c3 + 20].copy_from_slice(&0x0012_0000u32.to_le_bytes());
    bin
}

fn synth_mobileprovision_bytes(team_id: &str, app_id: &str) -> Vec<u8> {
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>TeamIdentifier</key><array><string>{team_id}</string></array>
  <key>Entitlements</key><dict>
    <key>application-identifier</key><string>{team_id}.{app_id}</string>
    <key>get-task-allow</key><false/>
  </dict>
</dict></plist>"#
    );

    xcloom_test_support::cms_signed_data(xml.as_bytes())
}

fn build_sample_xcarchive(
    archive_dir: &Path,
    build_machine: &str,
    app_uuid: [u8; 16],
    dsym_uuid: [u8; 16],
    minos_packed: u32,
    team_id: &str,
) {
    let app_dir = archive_dir
        .join("Products")
        .join("Applications")
        .join("Parity.app");
    let dsym_dwarf_dir = archive_dir
        .join("dSYMs")
        .join("Parity.app.dSYM")
        .join("Contents")
        .join("Resources")
        .join("DWARF");
    fs::create_dir_all(&app_dir).unwrap();
    fs::create_dir_all(&dsym_dwarf_dir).unwrap();

    let mut root_info = Dictionary::new();
    root_info.insert("ArchiveVersion".into(), PlistValue::Integer(2.into()));
    root_info.insert("SchemeName".into(), PlistValue::String("Parity".into()));
    write_plist_with_format(
        &archive_dir.join("Info.plist"),
        &root_info,
        PlistFormat::Xml,
    )
    .unwrap();

    let exec_path = app_dir.join("Parity");
    fs::write(
        &exec_path,
        synth_macho_with_uuid_and_minos(0x0100_000c, app_uuid, minos_packed),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&exec_path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fs::write(
        app_dir.join("embedded.mobileprovision"),
        synth_mobileprovision_bytes(team_id, "com.example.parity"),
    )
    .unwrap();

    let mut app_info = Dictionary::new();
    app_info.insert(
        "CFBundleExecutable".into(),
        PlistValue::String("Parity".into()),
    );
    app_info.insert(
        "CFBundleIdentifier".into(),
        PlistValue::String("com.example.parity".into()),
    );
    app_info.insert(
        "CFBundleShortVersionString".into(),
        PlistValue::String("1.0.0".into()),
    );
    app_info.insert(
        "BuildMachineOSBuild".into(),
        PlistValue::String(build_machine.into()),
    );
    app_info.insert("LSRequiresIPhoneOS".into(), PlistValue::Boolean(true));
    write_plist_with_format(&app_dir.join("Info.plist"), &app_info, PlistFormat::Xml).unwrap();

    fs::write(
        dsym_dwarf_dir.join("Parity"),
        synth_macho_with_uuid_and_minos(0x0100_000c, dsym_uuid, minos_packed),
    )
    .unwrap();

    let mut ent = Dictionary::new();
    ent.insert(
        "application-identifier".into(),
        PlistValue::String(format!("{team_id}.com.example.parity")),
    );
    let mut ent_map = BTreeMap::new();
    ent_map.insert(app_dir.clone(), ent);
    sign_app_tree_pure(&app_dir, team_id, &ent_map, &SigningMaterial::AdHoc).unwrap();
}

#[cfg(feature = "oracle-tests")]
#[test]
fn diff_xcarchives_verifies_equivalence_allowlist_dsym_uuid_macho_and_codesign() {
    let tmp = tempfile::tempdir().unwrap();
    let uuid_a = [0x11u8; 16];
    let uuid_b = [0x22u8; 16];

    let arch_lhs = tmp.path().join("lhs.xcarchive");
    let arch_rhs = tmp.path().join("rhs.xcarchive");
    build_sample_xcarchive(
        &arch_lhs,
        "24A335",
        uuid_a,
        uuid_a,
        0x0011_0000,
        "TEAM111111",
    );
    build_sample_xcarchive(
        &arch_rhs,
        "24B9999", // different length, allowlisted via ignore_plist_keys!
        uuid_b,
        uuid_b,
        0x0011_0000,
        "TEAM111111",
    );

    let opts = ArchiveDiffOptions {
        ignore_plist_keys: vec!["BuildMachineOSBuild".to_string()],
        verify_codesign: true,
        self_diff_baseline: None,
    };
    let rep_ok = diff_xcarchives(&arch_lhs, &arch_rhs, &opts).unwrap();
    assert!(
        rep_ok.equivalent,
        "expected equivalent archives, got mismatches: {:?}",
        rep_ok.mismatches
    );

    // Without allowlisting `BuildMachineOSBuild`, diff MUST report `info_plist` mismatch!
    let rep_strict = diff_xcarchives(
        &arch_lhs,
        &arch_rhs,
        &ArchiveDiffOptions {
            ignore_plist_keys: Vec::new(),
            verify_codesign: false,
            self_diff_baseline: None,
        },
    )
    .unwrap();
    assert!(!rep_strict.equivalent);
    assert!(rep_strict
        .mismatches
        .iter()
        .any(|m| m.category == "info_plist" && m.detail.contains("BuildMachineOSBuild")));

    // Corrupt `.dSYM` UUID + `LC_BUILD_VERSION` + `TeamIdentifier` on a third archive -> must catch all 3!
    let arch_bad = tmp.path().join("bad.xcarchive");
    build_sample_xcarchive(
        &arch_bad,
        "24A335",
        uuid_a,
        [0x99u8; 16], // mismatched dSYM UUID!
        0x0010_0000,  // iOS 16.0 != 17.0!
        "TEAM999999", // mismatched provisioning TeamIdentifier & codesign entitlements!
    );
    let rep_bad = diff_xcarchives(&arch_lhs, &arch_bad, &opts).unwrap();
    assert!(!rep_bad.equivalent);
    for expected_cat in [
        "dsym_uuid",
        "macho_build_version",
        "provisioning_profile",
        "codesign_entitlements",
    ] {
        assert!(
            rep_bad
                .mismatches
                .iter()
                .any(|m| m.category == expected_cat),
            "missing expected mismatch category '{expected_cat}' in {:?}",
            rep_bad.mismatches
        );
    }
}

#[cfg(feature = "oracle-tests")]
#[test]
fn diff_ipas_unpacks_via_zip_reader_and_detects_mode_and_file_drift() {
    let tmp = tempfile::tempdir().unwrap();
    let arch1 = tmp.path().join("a1.xcarchive");
    let arch2 = tmp.path().join("a2.xcarchive");
    let uuid = [0x44u8; 16];
    build_sample_xcarchive(&arch1, "24A335", uuid, uuid, 0x0011_0000, "TEAM222222");
    build_sample_xcarchive(&arch2, "24A335", uuid, uuid, 0x0011_0000, "TEAM222222");

    let stage1 = tmp.path().join("s1");
    let stage2 = tmp.path().join("s2");
    xcloom_core::fs_clone::clone_or_copy_entry(
        &arch1.join("Products/Applications/Parity.app"),
        &stage1.join("Payload/Parity.app"),
    )
    .unwrap();
    xcloom_core::fs_clone::clone_or_copy_entry(
        &arch2.join("Products/Applications/Parity.app"),
        &stage2.join("Payload/Parity.app"),
    )
    .unwrap();

    let ipa1 = tmp.path().join("one.ipa");
    let ipa2 = tmp.path().join("two.ipa");
    pack_directory_to_ipa_zip(&stage1, &["Payload"], &ipa1).unwrap();
    pack_directory_to_ipa_zip(&stage2, &["Payload"], &ipa2).unwrap();

    let opts = ArchiveDiffOptions {
        ignore_plist_keys: Vec::new(),
        verify_codesign: true,
        self_diff_baseline: None,
    };
    let eq_rep = diff_ipas(&ipa1, &ipa2, &opts).unwrap();
    assert!(
        eq_rep.equivalent,
        "identical IPAs must be equivalent: {:?}",
        eq_rep.mismatches
    );

    // Add an extra file & strip `+x` on executable in stage2 -> must fail `file_tree`, `file_mode`, and `codesign_verify`!
    fs::write(stage2.join("Payload/Parity.app/extra.json"), b"{}").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            stage2.join("Payload/Parity.app/Parity"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
    }
    let ipa3 = tmp.path().join("three.ipa");
    pack_directory_to_ipa_zip(&stage2, &["Payload"], &ipa3).unwrap();

    let drift_rep = diff_ipas(&ipa1, &ipa3, &opts).unwrap();
    assert!(!drift_rep.equivalent);
    assert!(drift_rep
        .mismatches
        .iter()
        .any(|m| m.category == "file_tree"));
    #[cfg(unix)]
    assert!(drift_rep
        .mismatches
        .iter()
        .any(|m| m.category == "file_mode"));
    assert!(drift_rep
        .mismatches
        .iter()
        .any(|m| m.category == "codesign_verify"));
}

fn build_raw_zip(entries: &[(&str, u16, &[u8], u32, u32)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(entries.len() * 96 + 64);
    let mut cd = Vec::with_capacity(entries.len() * 64);
    for &(name, method, payload, spoofed_uncomp_sz, ext_attr) in entries {
        let lhdr_off = out.len() as u32;
        let nb = name.as_bytes();
        let crc = crc32fast::hash(payload);
        // Local file header
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&spoofed_uncomp_sz.to_le_bytes());
        out.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(nb);
        out.extend_from_slice(payload);

        // Central directory header
        cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        cd.extend_from_slice(&0x031eu16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&method.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        cd.extend_from_slice(&spoofed_uncomp_sz.to_le_bytes());
        cd.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&ext_attr.to_le_bytes());
        cd.extend_from_slice(&lhdr_off.to_le_bytes());
        cd.extend_from_slice(nb);
    }
    let cd_off = out.len() as u32;
    out.extend_from_slice(&cd);
    let cd_len = cd.len() as u32;
    let count = entries.len() as u16;
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_len.to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn unpack_ipa_confined_rejects_spoofed_cd_deflate_bomb_symlinks_traversal_and_entry_flood() {
    use flate2::write::DeflateEncoder;
    use flate2::Compression;
    use std::io::Write;

    let tmp = tempfile::tempdir().unwrap();

    // 1. Spoofed Central Directory `uncompressed_size = 0` deflate bomb:
    //    Each entry inflates to 16 KiB while lying `uncompressed_size = 0`.
    //    With per-entry limit 32 KiB and total limit 24 KiB, entry #1 inflates 16 KiB (counted by actual bytes!)
    //    and entry #2 hits `take(8 KiB + 1)` and fails closed!
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::best());
    enc.write_all(&vec![b'Z'; 16 * 1024]).unwrap();
    let deflated_16k = enc.finish().unwrap();

    let bomb_ipa = tmp.path().join("spoofed_bomb.ipa");
    let bomb_bytes = build_raw_zip(&[
        (
            "Payload/App.app/part1.bin",
            8,
            &deflated_16k,
            0,
            0o100644 << 16,
        ),
        (
            "Payload/App.app/part2.bin",
            8,
            &deflated_16k,
            0,
            0o100644 << 16,
        ),
    ]);
    fs::write(&bomb_ipa, &bomb_bytes).unwrap();
    let bomb_err = unpack_ipa_confined_with_limits(
        &bomb_ipa,
        &tmp.path().join("stage_bomb"),
        100,
        32 * 1024,
        24 * 1024,
    )
    .unwrap_err();
    let bomb_msg = format!("{bomb_err:#}");
    assert!(
        bomb_msg.contains("safety cap") || bomb_msg.contains("budget"),
        "unexpected bomb error: {bomb_msg}"
    );

    // 2. Entry-count cap breach (`max_entries = 1` on 2-entry archive)
    let cap_err = unpack_ipa_confined_with_limits(
        &bomb_ipa,
        &tmp.path().join("stage_cap"),
        1,
        64 * 1024,
        64 * 1024,
    )
    .unwrap_err();
    assert!(cap_err.to_string().contains("exceeds safety limit"));

    // 3. Symlink entry inside `.ipa` -> rejected unconditionally!
    let sym_ipa = tmp.path().join("symlink_entry.ipa");
    let sym_bytes = build_raw_zip(&[(
        "Payload/App.app/Info.plist",
        0,
        b"../Outside.plist",
        16,
        0o120777 << 16,
    )]);
    fs::write(&sym_ipa, &sym_bytes).unwrap();
    let sym_err = unpack_ipa_confined(&sym_ipa, &tmp.path().join("stage_sym")).unwrap_err();
    assert!(sym_err.to_string().contains("symlink"));

    // 4. `..` traversal and `/etc/passwd` absolute paths -> rejected with `unsafe member path`!
    for bad_name in ["../escape.txt", "/etc/passwd", "Payload/App.app/../../pwn"] {
        let p_ipa = tmp.path().join("trav.ipa");
        fs::write(&p_ipa, build_raw_zip(&[(bad_name, 0, b"x", 1, 0)])).unwrap();
        let e = unpack_ipa_confined(&p_ipa, &tmp.path().join("stage_trav")).unwrap_err();
        assert!(
            e.to_string().contains("unsafe member path"),
            "expected unsafe member path for '{bad_name}', got: {e}"
        );
    }

    // 5. Bad CRC-32 -> rejected by `unpack_ipa_confined` (not only preflight)!
    let crc_ipa = tmp.path().join("bad_crc.ipa");
    let mut crc_bytes = build_raw_zip(&[("Payload/App.app/ok.txt", 0, b"hello", 5, 0)]);
    // Flip a byte inside the local-file data payload without updating CRC-32.
    let payload_pos = crc_bytes
        .windows(5)
        .position(|w| w == b"hello")
        .expect("payload present");
    crc_bytes[payload_pos] ^= 0xff;
    fs::write(&crc_ipa, &crc_bytes).unwrap();
    let crc_err = unpack_ipa_confined(&crc_ipa, &tmp.path().join("stage_crc")).unwrap_err();
    assert!(
        format!("{crc_err:#}").contains("CRC-32"),
        "expected CRC-32 rejection, got: {crc_err:#}"
    );

    // 6. Overlapped-file zip bomb (two CD records pointing at local header offset 0) -> rejected!
    let ov_ipa = tmp.path().join("overlap.ipa");
    let mut ov_bytes = build_raw_zip(&[("a.txt", 0, b"abcde", 5, 0), ("b.txt", 0, b"fghij", 5, 0)]);
    let second_cd_off = ov_bytes.len() - 22 - (46 + 5) + 42;
    ov_bytes[second_cd_off..second_cd_off + 4].copy_from_slice(&0u32.to_le_bytes());
    fs::write(&ov_ipa, &ov_bytes).unwrap();
    let ov_err = unpack_ipa_confined(&ov_ipa, &tmp.path().join("stage_ov")).unwrap_err();
    assert!(
        format!("{ov_err:#}").contains("overlapping"),
        "expected overlapping-member rejection, got: {ov_err:#}"
    );

    // 7. Forged DEFLATE expansion ratio (> 1032:1) -> rejected before decoding!
    let ratio_ipa = tmp.path().join("bad_ratio.ipa");
    let ratio_bytes = build_raw_zip(&[(
        "Payload/App.app/forged.bin",
        8,
        b"\x03\x00",
        50_000,
        0o100644 << 16,
    )]);
    fs::write(&ratio_ipa, &ratio_bytes).unwrap();
    let ratio_err = unpack_ipa_confined(&ratio_ipa, &tmp.path().join("stage_ratio")).unwrap_err();
    assert!(
        format!("{ratio_err:#}").contains("expansion ratio"),
        "expected DEFLATE expansion ratio rejection, got: {ratio_err:#}"
    );
}

#[cfg(feature = "oracle-tests")]
fn resign_parity_app(archive: &Path, team_id: &str) {
    let app_dir = archive.join("Products/Applications/Parity.app");
    let mut ent = Dictionary::new();
    ent.insert(
        "application-identifier".into(),
        PlistValue::String(format!("{team_id}.com.example.parity")),
    );
    let mut ent_map = BTreeMap::new();
    ent_map.insert(app_dir.clone(), ent);
    sign_app_tree_pure(&app_dir, team_id, &ent_map, &SigningMaterial::AdHoc).unwrap();
}

#[cfg(feature = "oracle-tests")]
#[test]
fn diff_detects_same_size_content_drift_in_machine_code_assets_and_config() {
    let tmp = tempfile::tempdir().unwrap();
    let lhs = tmp.path().join("lhs.xcarchive");
    let rhs = tmp.path().join("rhs.xcarchive");
    let uuid = [0x31u8; 16];
    for (arch, assets, config) in [
        (&lhs, [0xAAu8; 64], "https://api.example.com/v1"),
        (&rhs, [0xABu8; 64], "https://api.exampla.com/v1"),
    ] {
        build_sample_xcarchive(arch, "24A335", uuid, uuid, 0x0011_0000, "TEAM333333");
        let app = arch.join("Products/Applications/Parity.app");
        fs::write(app.join("Assets.car"), assets).unwrap();
        fs::write(app.join("config.json"), format!("{{\"api\":\"{config}\"}}")).unwrap();
        if arch == &rhs {
            // Same-size machine-code change: `ret` -> `nop` at the start of `__text`.
            let exe = app.join("Parity");
            let mut bin = fs::read(&exe).unwrap();
            bin[0x1000..0x1004].copy_from_slice(&0xd503_201fu32.to_le_bytes());
            fs::write(&exe, bin).unwrap();
        }
        resign_parity_app(arch, "TEAM333333");
    }

    let opts = ArchiveDiffOptions {
        ignore_plist_keys: Vec::new(),
        verify_codesign: true,
        self_diff_baseline: None,
    };
    let rep = diff_xcarchives(&lhs, &rhs, &opts).unwrap();
    assert!(
        !rep.equivalent,
        "content drift must not be EQUIVALENT: {rep:?}"
    );
    assert!(!rep.content_equivalent);
    assert!(
        rep.structurally_equivalent,
        "only content differs: {:?}",
        rep.mismatches
    );
    let has = |cat: &str, path: &str| {
        rep.mismatches
            .iter()
            .any(|m| m.category == cat && m.path.ends_with(path))
    };
    assert!(
        has("macho_content", "Parity.app/Parity"),
        "{:?}",
        rep.mismatches
    );
    assert!(
        has("content", "Parity.app/Assets.car"),
        "{:?}",
        rep.mismatches
    );
    assert!(
        has("content", "Parity.app/config.json"),
        "{:?}",
        rep.mismatches
    );
    // Signature artifacts that changed because the content changed are listed, not hidden.
    assert!(rep
        .normalized
        .iter()
        .any(|n| n.kind == "code_signature_resources"));
    assert_eq!(rep.summary["content_mismatch_count"].as_u64(), Some(3));
}

#[test]
fn diff_lists_every_normalized_uuid_signature_and_plist_difference() {
    let tmp = tempfile::tempdir().unwrap();
    let lhs = tmp.path().join("lhs.xcarchive");
    let rhs = tmp.path().join("rhs.xcarchive");
    build_sample_xcarchive(
        &lhs,
        "24A335",
        [0x01; 16],
        [0x01; 16],
        0x0011_0000,
        "TEAM444444",
    );
    build_sample_xcarchive(
        &rhs,
        "24B999",
        [0x02; 16],
        [0x02; 16],
        0x0011_0000,
        "TEAM444444",
    );
    let mut root = Dictionary::new();
    root.insert("ArchiveVersion".into(), PlistValue::Integer(2.into()));
    root.insert("SchemeName".into(), PlistValue::String("Parity".into()));
    root.insert(
        "CreationDate".into(),
        PlistValue::String("2026-01-01".into()),
    );
    write_plist_with_format(&lhs.join("Info.plist"), &root, PlistFormat::Xml).unwrap();
    root.insert(
        "CreationDate".into(),
        PlistValue::String("2026-02-02".into()),
    );
    write_plist_with_format(&rhs.join("Info.plist"), &root, PlistFormat::Binary).unwrap();

    let rep = diff_xcarchives(
        &lhs,
        &rhs,
        &ArchiveDiffOptions {
            ignore_plist_keys: vec!["BuildMachineOSBuild".into()],
            verify_codesign: false,
            self_diff_baseline: None,
        },
    )
    .unwrap();
    assert!(rep.equivalent, "{:?}", rep.mismatches);
    assert!(rep.structurally_equivalent && rep.content_equivalent);
    let kinds: BTreeSet<&str> = rep.normalized.iter().map(|n| n.kind.as_str()).collect();
    for k in [
        "macho_lc_uuid",
        "macho_code_signature",
        "ignored_plist_key",
        "archive_creation_date",
        "code_signature_resources",
    ] {
        assert!(
            kinds.contains(k),
            "missing normalized kind {k}: {:?}",
            rep.normalized
        );
    }
    // UUID normalization is applied to the dSYM DWARF file as well as the executable.
    assert!(rep
        .normalized
        .iter()
        .any(|n| n.kind == "macho_lc_uuid" && n.path.contains(".dSYM/")));
    let rules = rep.summary["normalization_rules"].as_array().unwrap();
    assert_eq!(rules.len(), NORMALIZATION_RULES.len());
}

#[test]
fn diff_ipas_compares_symlink_targets_apple_double_and_real_dot_underscore_files() {
    let tmp = tempfile::tempdir().unwrap();
    let mk = |name: &str, link_target: &[u8], dot_cfg: &[u8]| {
        let p = tmp.path().join(name);
        let apple_double: &[u8] = &[0x00, 0x05, 0x16, 0x07, 0, 2, 0, 0, b'M', b'a', b'c'];
        fs::write(
            &p,
            build_raw_zip(&[
                ("Payload/", 0, b"", 0, 0o040755 << 16),
                ("Payload/App.app/", 0, b"", 0, 0o040755 << 16),
                (
                    "Payload/App.app/Resources/data.txt",
                    0,
                    b"hello",
                    5,
                    0o100644 << 16,
                ),
                (
                    "Payload/App.app/Current",
                    0,
                    link_target,
                    link_target.len() as u32,
                    0o120777 << 16,
                ),
                (
                    "Payload/App.app/Up",
                    0,
                    b"../../outside",
                    13,
                    0o120777 << 16,
                ),
                (
                    "Payload/App.app/._settings",
                    0,
                    dot_cfg,
                    dot_cfg.len() as u32,
                    0o100644 << 16,
                ),
                (
                    "Payload/App.app/._data.txt",
                    0,
                    apple_double,
                    apple_double.len() as u32,
                    0o100644 << 16,
                ),
            ]),
        )
        .unwrap();
        p
    };
    let a = mk("a.ipa", b"Resources/data.txt", b"mode=prod");
    let b = mk("b.ipa", b"Resources/data.txt", b"mode=prod");
    let c = mk("c.ipa", b"Resources", b"mode=test");
    let opts = ArchiveDiffOptions::default();

    let same = diff_ipas(&a, &b, &opts).unwrap();
    assert!(same.equivalent, "{:?}", same.mismatches);
    assert!(same
        .normalized
        .iter()
        .any(|n| n.kind == "finder_metadata" && n.path.ends_with("._data.txt")));

    let drift = diff_ipas(&a, &c, &opts).unwrap();
    assert!(!drift.equivalent);
    assert!(drift
        .mismatches
        .iter()
        .any(|m| m.category == "symlink_target" && m.path.ends_with("App.app/Current")));
    assert!(drift
        .mismatches
        .iter()
        .any(|m| m.category == "content" && m.path.ends_with("App.app/._settings")));

    // The escaping link was compared by target but never created on disk.
    let stage = tmp.path().join("stage");
    let links = unpack_zip_confined_impl(
        &a,
        &stage,
        DEFAULT_MAX_IPA_ENTRIES,
        MAX_IPA_SINGLE_ENTRY_BYTES,
        MAX_IPA_TOTAL_UNPACK_BYTES,
        ZipUnpackMode::DiffOracle,
    )
    .unwrap();
    assert_eq!(
        links.get("Payload/App.app/Up").map(String::as_str),
        Some("../../outside")
    );
    assert!(fs::symlink_metadata(stage.join("Payload/App.app/Up")).is_err());
    assert_eq!(
        fs::read_link(stage.join("Payload/App.app/Current")).unwrap(),
        PathBuf::from("Resources/data.txt")
    );
    assert_eq!(
        fs::read(stage.join("Payload/App.app/._settings")).unwrap(),
        b"mode=prod"
    );
}

#[test]
fn diff_ipas_accepts_more_than_16384_entries() {
    let tmp = tempfile::tempdir().unwrap();
    // 16,386 central-directory records (> 16,384 boundary). The reader refuses repeated
    // member names, so the bulk records are uniquely named symlinks with absolute targets:
    // the diff records those without touching the file system, which keeps this test fast.
    let links: Vec<String> = (0..16_385).map(|i| format!("Payload/l{i}")).collect();
    let mut entries: Vec<(&str, u16, &[u8], u32, u32)> = links
        .iter()
        .map(|l| (l.as_str(), 0, &b"/x"[..], 2, 0o120777 << 16))
        .collect();
    entries.push(("Payload/App.app/Info.bin", 0, b"x", 1, 0o100644 << 16));
    let raw = build_raw_zip(&entries);
    let a = tmp.path().join("big_a.ipa");
    let b = tmp.path().join("big_b.ipa");
    fs::write(&a, &raw).unwrap();
    fs::write(&b, &raw).unwrap();
    let rep = diff_ipas(&a, &b, &ArchiveDiffOptions::default()).unwrap();
    assert!(rep.equivalent, "{:?}", rep.mismatches);
}

#[test]
fn diff_ipas_rejects_empty_trees_and_discovers_root_and_frameworks() {
    let tmp = tempfile::tempdir().unwrap();
    let empty_a = tmp.path().join("EmptyA.app");
    let empty_b = tmp.path().join("EmptyB.app");
    fs::create_dir_all(&empty_a).unwrap();
    fs::create_dir_all(&empty_b).unwrap();
    let rep = diff_ipas(
        &empty_a,
        &empty_b,
        &ArchiveDiffOptions {
            verify_codesign: false,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!rep.equivalent);
    assert!(!rep.structurally_equivalent);
    assert!(
        rep.mismatches
            .iter()
            .any(|m| m.category == "file_tree" && m.detail.contains("empty")),
        "empty tree pair must fail closed: {:?}",
        rep.mismatches
    );

    let app = tmp.path().join("Sample.app");
    let fw = app.join("Frameworks/CoreKit.framework");
    let ext = app.join("PlugIns/Widget.appex");
    fs::create_dir_all(&fw).unwrap();
    fs::create_dir_all(&ext).unwrap();
    for b in [&app, &fw, &ext] {
        fs::write(
            b.join("Info.plist"),
            b"<plist version=\"1.0\"><dict/></plist>",
        )
        .unwrap();
    }
    let found: Vec<PathBuf> = discover_all_apps_and_extensions_under(&app);
    assert!(found.contains(&app), "missing root .app: {found:?}");
    assert!(found.contains(&fw), "missing nested framework: {found:?}");
    assert!(found.contains(&ext), "missing nested appex: {found:?}");
}

#[test]
fn diff_ipas_detects_macho_load_commands_and_simulator_entitlements_section() {
    fn synth_macho(
        filetype: u32,
        rpath: &str,
        dylib_cmd: u32,
        entitlements_xml: Option<&str>,
    ) -> Vec<u8> {
        fn align8(n: usize) -> usize {
            (n + 7) & !7
        }
        let mut cmds = Vec::new();
        let mut ncmds = 0u32;

        // LC_RPATH (0x8000_001c)
        let rp_bytes = rpath.as_bytes();
        let rp_size = align8(12 + rp_bytes.len() + 1) as u32;
        cmds.extend_from_slice(&0x8000_001cu32.to_le_bytes());
        cmds.extend_from_slice(&rp_size.to_le_bytes());
        cmds.extend_from_slice(&12u32.to_le_bytes());
        cmds.extend_from_slice(rp_bytes);
        cmds.resize(cmds.len() + (rp_size as usize - 12 - rp_bytes.len()), 0);
        ncmds += 1;

        // dylib load command (LC_LOAD_DYLIB=0xc or LC_LOAD_WEAK_DYLIB=0x8000_0018)
        let dl_bytes = b"@rpath/Kit.framework/Kit";
        let dl_size = align8(24 + dl_bytes.len() + 1) as u32;
        cmds.extend_from_slice(&dylib_cmd.to_le_bytes());
        cmds.extend_from_slice(&dl_size.to_le_bytes());
        cmds.extend_from_slice(&24u32.to_le_bytes());
        cmds.extend_from_slice(&0u32.to_le_bytes());
        cmds.extend_from_slice(&0x0001_0000u32.to_le_bytes());
        cmds.extend_from_slice(&0x0001_0000u32.to_le_bytes());
        cmds.extend_from_slice(dl_bytes);
        cmds.resize(cmds.len() + (dl_size as usize - 24 - dl_bytes.len()), 0);
        ncmds += 1;

        let mut seg_payload = Vec::new();
        if let Some(xml) = entitlements_xml {
            let ent_bytes = xml.as_bytes();
            let seg_cmd_size = 72u32 + 80u32;
            let data_off = (32 + cmds.len() + seg_cmd_size as usize) as u32;
            cmds.extend_from_slice(&0x19u32.to_le_bytes()); // LC_SEGMENT_64
            cmds.extend_from_slice(&seg_cmd_size.to_le_bytes());
            let mut segname = [0u8; 16];
            segname[..6].copy_from_slice(b"__TEXT");
            cmds.extend_from_slice(&segname);
            cmds.extend_from_slice(&0x1_0000_0000u64.to_le_bytes());
            cmds.extend_from_slice(&0x4000u64.to_le_bytes());
            cmds.extend_from_slice(&0u64.to_le_bytes());
            cmds.extend_from_slice(&(data_off as u64 + ent_bytes.len() as u64).to_le_bytes());
            cmds.extend_from_slice(&5u32.to_le_bytes());
            cmds.extend_from_slice(&5u32.to_le_bytes());
            cmds.extend_from_slice(&1u32.to_le_bytes());
            cmds.extend_from_slice(&0u32.to_le_bytes());
            let mut sectname = [0u8; 16];
            sectname[..14].copy_from_slice(b"__entitlements");
            cmds.extend_from_slice(&sectname);
            cmds.extend_from_slice(&segname);
            cmds.extend_from_slice(&0x1_0000_1000u64.to_le_bytes());
            cmds.extend_from_slice(&(ent_bytes.len() as u64).to_le_bytes());
            cmds.extend_from_slice(&data_off.to_le_bytes());
            cmds.extend_from_slice(&0u32.to_le_bytes());
            cmds.extend_from_slice(&0u32.to_le_bytes());
            cmds.extend_from_slice(&0u32.to_le_bytes());
            cmds.extend_from_slice(&0u32.to_le_bytes());
            cmds.extend_from_slice(&0u32.to_le_bytes());
            cmds.extend_from_slice(&0u32.to_le_bytes());
            cmds.extend_from_slice(&0u32.to_le_bytes());
            ncmds += 1;
            seg_payload.extend_from_slice(ent_bytes);
        }

        let mut out = Vec::new();
        out.extend_from_slice(&0xfeed_facfu32.to_le_bytes()); // MH_MAGIC_64
        out.extend_from_slice(&0x0100_000cu32.to_le_bytes()); // arm64
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&filetype.to_le_bytes());
        out.extend_from_slice(&ncmds.to_le_bytes());
        out.extend_from_slice(&(cmds.len() as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&cmds);
        out.extend_from_slice(&seg_payload);
        out
    }

    let tmp = tempfile::tempdir().unwrap();
    let app_a = tmp.path().join("A.app");
    let app_b = tmp.path().join("B.app");
    fs::create_dir_all(&app_a).unwrap();
    fs::create_dir_all(&app_b).unwrap();

    let xml_a = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>application-identifier</key><string>TEAM1.com.example.a</string></dict></plist>"#;
    let xml_b = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>application-identifier</key><string>TEAM1.com.example.a</string><key>com.apple.security.application-groups</key><array><string>group.a</string></array></dict></plist>"#;

    // Strong vs weak dylib, different LC_RPATH, and different __TEXT,__entitlements XML payload.
    fs::write(
        app_a.join("App"),
        synth_macho(2, "@executable_path/Frameworks", 0x0000_000c, Some(xml_a)),
    )
    .unwrap();
    fs::write(
        app_b.join("App"),
        synth_macho(2, "@loader_path/Frameworks", 0x8000_0018, Some(xml_b)),
    )
    .unwrap();

    let rep = diff_ipas(
        &app_a,
        &app_b,
        &ArchiveDiffOptions {
            verify_codesign: false,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!rep.structurally_equivalent);
    assert!(
        rep.mismatches
            .iter()
            .any(|m| m.category == "macho_load_commands" && m.detail.contains("LC_RPATH")),
        "expected LC_RPATH mismatch: {:?}",
        rep.mismatches
    );
    assert!(
        rep.mismatches
            .iter()
            .any(|m| m.category == "macho_load_commands" && m.detail.contains("dylib")),
        "expected dylib load-kind mismatch: {:?}",
        rep.mismatches
    );
    assert!(
        rep.mismatches
            .iter()
            .any(|m| m.category == "entitlements_section"
                && m.detail.contains("com.apple.security.application-groups")),
        "expected entitlements_section mismatch even with verify_codesign=false: {:?}",
        rep.mismatches
    );
}

#[test]
fn diff_ipas_appintents_nlu_version_filename_matches_payload_and_fails_closed_on_drift() {
    let tmp = tempfile::tempdir().unwrap();
    let opts = ArchiveDiffOptions::default();
    let h1 = "1b99d3a61f172b0191acb820be1f73d4";
    let h2 = "244efa8684680c2bce87261ee127f66d";
    let h3 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    // 1. Positive: different 32-lowercase-hex `.version` names under `*.lproj/nlu.appintents/`
    //    with identical payload normalize cleanly (including nested extension bundles).
    let lhs = tmp.path().join("ok_lhs.app");
    let rhs = tmp.path().join("ok_rhs.app");
    for (root, en_hash, ext_hash) in [(&lhs, h1, h2), (&rhs, h2, h3)] {
        let en = root.join("en.lproj/nlu.appintents");
        let ext = root.join("PlugIns/Share.appex/de.lproj/nlu.appintents");
        fs::create_dir_all(&en).unwrap();
        fs::create_dir_all(&ext).unwrap();
        fs::write(en.join(format!("{en_hash}.version")), [0u8]).unwrap();
        fs::write(ext.join(format!("{ext_hash}.version")), [0u8]).unwrap();
        // Matching filename on both sides produces zero normalization.
        let fr = root.join("fr.lproj/nlu.appintents");
        fs::create_dir_all(&fr).unwrap();
        fs::write(fr.join(format!("{h1}.version")), [0u8]).unwrap();
    }
    let rep = diff_ipas(&lhs, &rhs, &opts).unwrap();
    assert!(rep.equivalent, "{:?}", rep.mismatches);
    assert!(rep.structurally_equivalent);
    let nlu_norms: Vec<_> = rep
        .normalized
        .iter()
        .filter(|n| n.kind == "appintents_nlu_version_filename")
        .collect();
    assert_eq!(
        nlu_norms.len(),
        2,
        "expected 2 normalized dirs: {nlu_norms:?}"
    );
    assert!(nlu_norms.iter().all(|n| !n.path.contains("fr.lproj")));

    // 2. Payload byte difference must fail closed as structural `file_tree`
    //    (`structurally_equivalent == false`, never hidden in `CONTENT_CATEGORIES`).
    let pay_lhs = tmp.path().join("pay_lhs.app");
    let pay_rhs = tmp.path().join("pay_rhs.app");
    fs::create_dir_all(pay_lhs.join("en.lproj/nlu.appintents")).unwrap();
    fs::create_dir_all(pay_rhs.join("en.lproj/nlu.appintents")).unwrap();
    fs::write(
        pay_lhs.join(format!("en.lproj/nlu.appintents/{h1}.version")),
        [0u8],
    )
    .unwrap();
    fs::write(
        pay_rhs.join(format!("en.lproj/nlu.appintents/{h2}.version")),
        [1u8],
    )
    .unwrap();
    let pay_rep = diff_ipas(&pay_lhs, &pay_rhs, &opts).unwrap();
    assert!(!pay_rep.equivalent);
    assert!(
        !pay_rep.structurally_equivalent,
        "different payload under renamed .version must fail structurally_equivalent: {:?}",
        pay_rep.mismatches
    );
    assert!(
        pay_rep.mismatches.iter().any(|m| m.category == "file_tree"),
        "expected structural file_tree mismatch, got: {:?}",
        pay_rep.mismatches
    );
    assert!(
        !pay_rep
            .normalized
            .iter()
            .any(|n| n.kind == "appintents_nlu_version_filename"),
        "mismatched directory must not be normalized: {:?}",
        pay_rep.normalized
    );

    // 2b. Multi-file directory where one pair matches and another differs must refuse to normalize
    //     the directory so `structurally_equivalent == false`.
    let h4 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let part_lhs = tmp.path().join("part_lhs.app");
    let part_rhs = tmp.path().join("part_rhs.app");
    fs::create_dir_all(part_lhs.join("en.lproj/nlu.appintents")).unwrap();
    fs::create_dir_all(part_rhs.join("en.lproj/nlu.appintents")).unwrap();
    fs::write(
        part_lhs.join(format!("en.lproj/nlu.appintents/{h1}.version")),
        [0u8],
    )
    .unwrap();
    fs::write(
        part_lhs.join(format!("en.lproj/nlu.appintents/{h3}.version")),
        [7u8],
    )
    .unwrap();
    fs::write(
        part_rhs.join(format!("en.lproj/nlu.appintents/{h2}.version")),
        [0u8],
    )
    .unwrap();
    fs::write(
        part_rhs.join(format!("en.lproj/nlu.appintents/{h4}.version")),
        [8u8],
    )
    .unwrap();
    let part_rep = diff_ipas(&part_lhs, &part_rhs, &opts).unwrap();
    assert!(!part_rep.structurally_equivalent);
    assert!(part_rep
        .mismatches
        .iter()
        .any(|m| m.category == "file_tree"));
    assert!(!part_rep
        .normalized
        .iter()
        .any(|n| n.kind == "appintents_nlu_version_filename"));

    // 3. Cardinality mismatch (2 vs 1) must fail closed as structural `file_tree`.
    let card_lhs = tmp.path().join("card_lhs.app");
    let card_rhs = tmp.path().join("card_rhs.app");
    fs::create_dir_all(card_lhs.join("en.lproj/nlu.appintents")).unwrap();
    fs::create_dir_all(card_rhs.join("en.lproj/nlu.appintents")).unwrap();
    fs::write(
        card_lhs.join(format!("en.lproj/nlu.appintents/{h1}.version")),
        [0u8],
    )
    .unwrap();
    fs::write(
        card_lhs.join(format!("en.lproj/nlu.appintents/{h3}.version")),
        [0u8],
    )
    .unwrap();
    fs::write(
        card_rhs.join(format!("en.lproj/nlu.appintents/{h2}.version")),
        [0u8],
    )
    .unwrap();
    let card_rep = diff_ipas(&card_lhs, &card_rhs, &opts).unwrap();
    assert!(!card_rep.equivalent);
    assert!(!card_rep.structurally_equivalent);
    assert!(card_rep
        .mismatches
        .iter()
        .any(|m| m.category == "file_tree"));

    // 4. POSIX `+x` mismatch must fail closed structurally (`structurally_equivalent == false`).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode_lhs = tmp.path().join("mode_lhs.app");
        let mode_rhs = tmp.path().join("mode_rhs.app");
        fs::create_dir_all(mode_lhs.join("en.lproj/nlu.appintents")).unwrap();
        fs::create_dir_all(mode_rhs.join("en.lproj/nlu.appintents")).unwrap();
        let lp = mode_lhs.join(format!("en.lproj/nlu.appintents/{h1}.version"));
        let rp = mode_rhs.join(format!("en.lproj/nlu.appintents/{h2}.version"));
        fs::write(&lp, [0u8]).unwrap();
        fs::write(&rp, [0u8]).unwrap();
        fs::set_permissions(&lp, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&rp, fs::Permissions::from_mode(0o755)).unwrap();
        let mode_rep = diff_ipas(&mode_lhs, &mode_rhs, &opts).unwrap();
        assert!(!mode_rep.equivalent);
        assert!(!mode_rep.structurally_equivalent);
        assert!(
            mode_rep
                .mismatches
                .iter()
                .any(|m| m.category == "file_tree" || m.category == "file_mode"),
            "expected structural mismatch on +x mode drift, got: {:?}",
            mode_rep.mismatches
        );
    }

    // 5. Non-32-lowercase-hex names, uppercase hex, wrong parent dir, or directory entries fail
    //    closed as structural `file_tree`.
    for (case, lrel, rrel, is_dir) in [
        (
            "short",
            "en.lproj/nlu.appintents/abcd.version",
            "en.lproj/nlu.appintents/ef01.version",
            false,
        ),
        (
            "upper",
            "en.lproj/nlu.appintents/1B99D3A61F172B0191ACB820BE1F73D4.version",
            "en.lproj/nlu.appintents/244EFA8684680C2BCE87261EE127F66D.version",
            false,
        ),
        (
            "wrong_parent",
            "other/nlu.appintents/1b99d3a61f172b0191acb820be1f73d4.version",
            "other/nlu.appintents/244efa8684680c2bce87261ee127f66d.version",
            false,
        ),
        (
            "no_nlu_dir",
            "en.lproj/1b99d3a61f172b0191acb820be1f73d4.version",
            "en.lproj/244efa8684680c2bce87261ee127f66d.version",
            false,
        ),
        (
            "dir_not_file",
            "en.lproj/nlu.appintents/1b99d3a61f172b0191acb820be1f73d4.version",
            "en.lproj/nlu.appintents/244efa8684680c2bce87261ee127f66d.version",
            true,
        ),
    ] {
        let al = tmp.path().join(format!("neg_{case}_l.app"));
        let ar = tmp.path().join(format!("neg_{case}_r.app"));
        let lp = al.join(lrel);
        let rp = ar.join(rrel);
        if is_dir {
            fs::create_dir_all(&lp).unwrap();
            fs::create_dir_all(&rp).unwrap();
        } else {
            fs::create_dir_all(lp.parent().unwrap()).unwrap();
            fs::create_dir_all(rp.parent().unwrap()).unwrap();
            fs::write(&lp, [0u8]).unwrap();
            fs::write(&rp, [0u8]).unwrap();
        }
        let neg = diff_ipas(&al, &ar, &opts).unwrap();
        assert!(
            !neg.structurally_equivalent,
            "negative case {case} must fail closed: {neg:?}"
        );
        assert!(neg.mismatches.iter().any(|m| m.category == "file_tree"));
    }
}

#[test]
fn diff_ipas_xcode_swiftpm_workspace_dir_normalizes_empty_dir_and_fails_closed_otherwise() {
    let tmp = tempfile::tempdir().unwrap();
    let opts = ArchiveDiffOptions::default();

    // 1. Positive (both lhs-only and rhs-only): empty `<pkg>/.swiftpm` + `<pkg>/.swiftpm/xcode`
    //    when `<pkg>/Package.swift` is a regular file on both sides.
    let lhs = tmp.path().join("spm_lhs.app");
    let rhs = tmp.path().join("spm_rhs.app");
    for root in [&lhs, &rhs] {
        fs::create_dir_all(root.join("Actions/Sources")).unwrap();
        fs::write(
            root.join("Actions/Package.swift"),
            "// swift-tools-version: 6.0\n",
        )
        .unwrap();
        fs::write(root.join("Actions/Sources/A.swift"), "public enum A {}\n").unwrap();
    }
    fs::create_dir_all(lhs.join("Actions/.swiftpm/xcode")).unwrap();

    let rep = diff_ipas(&lhs, &rhs, &opts).unwrap();
    assert!(rep.equivalent, "{:?}", rep.mismatches);
    assert!(rep.structurally_equivalent);
    let norms: Vec<_> = rep
        .normalized
        .iter()
        .filter(|n| n.kind == "xcode_swiftpm_workspace_dir")
        .map(|n| n.path.as_str())
        .collect();
    assert_eq!(norms, vec!["Actions/.swiftpm", "Actions/.swiftpm/xcode"]);

    // Symmetric (rhs-only).
    let rep_rev = diff_ipas(&rhs, &lhs, &opts).unwrap();
    assert!(rep_rev.equivalent, "{:?}", rep_rev.mismatches);

    // 2. Non-empty `.swiftpm/xcode/` (contains a file) must fail closed.
    let nonempty_lhs = tmp.path().join("nonempty_lhs.app");
    let nonempty_rhs = tmp.path().join("nonempty_rhs.app");
    for root in [&nonempty_lhs, &nonempty_rhs] {
        fs::create_dir_all(root.join("Actions")).unwrap();
        fs::write(root.join("Actions/Package.swift"), "// pkg\n").unwrap();
    }
    fs::create_dir_all(nonempty_lhs.join("Actions/.swiftpm/xcode")).unwrap();
    fs::write(
        nonempty_lhs.join("Actions/.swiftpm/xcode/UserInterfaceState.xcuserstate"),
        b"state",
    )
    .unwrap();
    let nonempty_rep = diff_ipas(&nonempty_lhs, &nonempty_rhs, &opts).unwrap();
    assert!(!nonempty_rep.structurally_equivalent);
    assert!(nonempty_rep
        .mismatches
        .iter()
        .any(|m| m.category == "file_tree" && m.path.contains(".swiftpm")));

    // 3. Unexpected subdirectory under `.swiftpm/` (e.g. `package.xcworkspace`) must fail closed.
    let extra_dir_lhs = tmp.path().join("extradir_lhs.app");
    let extra_dir_rhs = tmp.path().join("extradir_rhs.app");
    for root in [&extra_dir_lhs, &extra_dir_rhs] {
        fs::create_dir_all(root.join("Actions")).unwrap();
        fs::write(root.join("Actions/Package.swift"), "// pkg\n").unwrap();
    }
    fs::create_dir_all(extra_dir_lhs.join("Actions/.swiftpm/package.xcworkspace")).unwrap();
    let extra_dir_rep = diff_ipas(&extra_dir_lhs, &extra_dir_rhs, &opts).unwrap();
    assert!(!extra_dir_rep.structurally_equivalent);

    // 4. Missing `Package.swift` must fail closed.
    let nopkg_lhs = tmp.path().join("nopkg_lhs.app");
    let nopkg_rhs = tmp.path().join("nopkg_rhs.app");
    fs::create_dir_all(nopkg_lhs.join("Plain/.swiftpm/xcode")).unwrap();
    fs::create_dir_all(nopkg_rhs.join("Plain")).unwrap();
    fs::write(nopkg_lhs.join("Plain/readme.txt"), "hi").unwrap();
    fs::write(nopkg_rhs.join("Plain/readme.txt"), "hi").unwrap();
    let nopkg_rep = diff_ipas(&nopkg_lhs, &nopkg_rhs, &opts).unwrap();
    assert!(!nopkg_rep.structurally_equivalent);

    // 5. `.swiftpm` as a regular file instead of directory must fail closed.
    let file_lhs = tmp.path().join("file_lhs.app");
    let file_rhs = tmp.path().join("file_rhs.app");
    for root in [&file_lhs, &file_rhs] {
        fs::create_dir_all(root.join("Actions")).unwrap();
        fs::write(root.join("Actions/Package.swift"), "// pkg\n").unwrap();
    }
    fs::write(file_lhs.join("Actions/.swiftpm"), b"not-a-dir").unwrap();
    let file_rep = diff_ipas(&file_lhs, &file_rhs, &opts).unwrap();
    assert!(!file_rep.structurally_equivalent);
}

#[test]
fn diff_ipas_macho_vs_non_macho_reports_file_type_mismatch_and_fails_se() {
    let tmp = tempfile::tempdir().unwrap();
    let opts = ArchiveDiffOptions::default();
    let macho_app = tmp.path().join("macho.app");
    let plain_app = tmp.path().join("plain.app");
    fs::create_dir_all(&macho_app).unwrap();
    fs::create_dir_all(&plain_app).unwrap();

    let macho_bytes = synth_macho_with_uuid_and_minos(0x0100_000c, [0x42u8; 16], 0x0012_0000);
    fs::write(macho_app.join("Helper"), &macho_bytes).unwrap();
    fs::write(plain_app.join("Helper"), b"not a macho binary\n").unwrap();

    // Direction 1: lhs is Mach-O, rhs is non-Mach-O.
    let rep_lhs = diff_ipas(&macho_app, &plain_app, &opts).unwrap();
    assert!(!rep_lhs.equivalent);
    assert!(
        !rep_lhs.structurally_equivalent,
        "Mach-O vs non-Mach-O must break structural equivalence: {rep_lhs:?}"
    );
    assert!(
        rep_lhs.mismatches.iter().any(|m| m.category == "file_type"
            && m.path == "Helper"
            && m.detail.contains("lhs is Mach-O")),
        "expected file_type mismatch for lhs Mach-O vs rhs non-Mach-O: {:?}",
        rep_lhs.mismatches
    );

    // Direction 2: lhs is non-Mach-O, rhs is Mach-O.
    let rep_rhs = diff_ipas(&plain_app, &macho_app, &opts).unwrap();
    assert!(!rep_rhs.equivalent);
    assert!(!rep_rhs.structurally_equivalent);
    assert!(
        rep_rhs.mismatches.iter().any(|m| m.category == "file_type"
            && m.path == "Helper"
            && m.detail.contains("rhs is Mach-O")),
        "expected file_type mismatch for rhs Mach-O vs lhs non-Mach-O: {:?}",
        rep_rhs.mismatches
    );
}

/// Differential check of the Mach-O normalization against real `clang` output and real
/// `/usr/bin/codesign` re-signing (identifiers of different length change the signature
/// size and `__LINKEDIT`), cached once per test binary.
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
mod apple_codesign_differential {
    use super::{diff_xcarchives, ArchiveDiffOptions};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::OnceLock;

    struct Bins {
        _dir: tempfile::TempDir,
        ret1: PathBuf,
        ret2: PathBuf,
    }

    fn bins() -> &'static Bins {
        static B: OnceLock<Bins> = OnceLock::new();
        B.get_or_init(|| {
            let dir = tempfile::tempdir().unwrap();
            let build = |val: u32| {
                let src = dir.path().join(format!("m{val}.c"));
                fs::write(&src, format!("int main(void) {{ return {val}; }}\n")).unwrap();
                let out = dir.path().join(format!("ret{val}"));
                let st = Command::new("/usr/bin/xcrun")
                    .args(["clang", "-O1", "-o"])
                    .arg(&out)
                    .arg(&src)
                    .status()
                    .unwrap();
                assert!(st.success());
                out
            };
            let (ret1, ret2) = std::thread::scope(|s| {
                let r1 = s.spawn(|| build(1));
                let r2 = build(2);
                (r1.join().unwrap(), r2)
            });
            Bins {
                _dir: dir,
                ret1,
                ret2,
            }
        })
    }

    fn codesign(path: &Path, ident: &str) {
        let out = Command::new("/usr/bin/codesign")
            .args(["--force", "--sign", "-", "--identifier", ident])
            .arg(path)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn codesign_resigned_binary_is_content_equal_but_different_code_is_not() {
        let b = bins();
        let tmp = tempfile::tempdir().unwrap();
        let lhs = tmp.path().join("l.xcarchive/Products/Applications/T.app");
        let rhs = tmp.path().join("r.xcarchive/Products/Applications/T.app");
        fs::create_dir_all(&lhs).unwrap();
        fs::create_dir_all(&rhs).unwrap();
        fs::copy(&b.ret1, lhs.join("T")).unwrap();
        fs::copy(&b.ret1, rhs.join("T")).unwrap();
        codesign(&lhs.join("T"), "a");
        codesign(
            &rhs.join("T"),
            "com.example.a.much.longer.identifier.string",
        );
        assert_ne!(
            fs::read(lhs.join("T")).unwrap(),
            fs::read(rhs.join("T")).unwrap()
        );

        let opts = ArchiveDiffOptions::default();
        let l_root = tmp.path().join("l.xcarchive");
        let r_root = tmp.path().join("r.xcarchive");
        let rep = diff_xcarchives(&l_root, &r_root, &opts).unwrap();
        assert!(rep.equivalent, "{:?}", rep.mismatches);
        assert!(rep
            .normalized
            .iter()
            .any(|n| n.kind == "macho_code_signature" && n.path.ends_with("T.app/T")));

        // `return 1` vs `return 2`: same size, different machine code (and LC_UUID).
        fs::copy(&b.ret2, rhs.join("T")).unwrap();
        assert_eq!(
            fs::metadata(lhs.join("T")).unwrap().len() > 0,
            fs::metadata(rhs.join("T")).unwrap().len() > 0
        );
        let rep2 = diff_xcarchives(&l_root, &r_root, &opts).unwrap();
        assert!(!rep2.equivalent);
        assert!(rep2.structurally_equivalent, "{:?}", rep2.mismatches);
        assert!(rep2
            .mismatches
            .iter()
            .any(|m| m.category == "macho_content" && m.path.ends_with("T.app/T")));
    }
}
