use super::*;

fn pack_ver(maj: u32, min: u32, pat: u32) -> u32 {
    (maj << 16) | (min << 8) | pat
}

fn build_macho_slice_with_cmds(cputype: u32, cpusubtype: u32, cmds: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut cmd_blob = Vec::new();
    for &(cmd_id, ref payload) in cmds {
        let cmdsize = (8 + payload.len() + 7) & !7;
        cmd_blob.extend_from_slice(&cmd_id.to_le_bytes());
        cmd_blob.extend_from_slice(&(cmdsize as u32).to_le_bytes());
        cmd_blob.extend_from_slice(payload);
        cmd_blob.resize(cmd_blob.len() + (cmdsize - 8 - payload.len()), 0);
    }
    let mut out = Vec::with_capacity(32 + cmd_blob.len());
    out.extend_from_slice(&0xfeed_facfu32.to_le_bytes());
    out.extend_from_slice(&cputype.to_le_bytes());
    out.extend_from_slice(&cpusubtype.to_le_bytes());
    out.extend_from_slice(&2u32.to_le_bytes());
    out.extend_from_slice(&(cmds.len() as u32).to_le_bytes());
    out.extend_from_slice(&(cmd_blob.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&cmd_blob);
    out
}

/// 64-bit little-endian `nlist_64` entry.
fn nlist64(strx: u32, n_type: u8, n_desc: u16, value: u64) -> Vec<u8> {
    let mut e = strx.to_le_bytes().to_vec();
    e.extend([n_type, 1]);
    e.extend(n_desc.to_le_bytes());
    e.extend(value.to_le_bytes());
    e
}

/// An entry with `n_strx == 0` has the empty name and owns none of the string table; the
/// table's leading padding is not counted for it. Offsets past the end are ignored.
#[test]
fn symtab_skips_empty_names_and_out_of_range_offsets() {
    const N_EXT_SECT: u8 = 0x0f;
    let mut slice = nlist64(0, N_EXT_SECT, 0, 0x1000);
    slice.extend(nlist64(2, N_EXT_SECT, 0, 0x2000));
    let stroff = slice.len();
    slice.extend(b" \0_a\0");
    let cmd = SymtabCommand {
        symoff: 0,
        nsyms: 2,
        stroff,
        strsize: 5,
    };
    let mut out = SymtabBreakdown::default();
    classify_symtab(&slice, true, false, cmd, &mut out);
    assert_eq!(out.global_symbols, 2);
    assert_eq!(out.global_bytes, 2 * 16 + 3, "{out:?}");

    let mut out = SymtabBreakdown::default();
    let huge = SymtabCommand {
        symoff: usize::MAX - 4,
        nsyms: usize::MAX,
        stroff: usize::MAX - 1,
        strsize: 10,
    };
    classify_symtab(&slice, true, false, huge, &mut out);
    assert_eq!(out, SymtabBreakdown::default());
}

#[test]
fn macho_deep_surfaces_lc_build_version_single_slice_and_file_api() {
    let mut bv_payload = Vec::new();
    bv_payload.extend_from_slice(&2u32.to_le_bytes()); // PLATFORM_IOS
    bv_payload.extend_from_slice(&pack_ver(17, 0, 0).to_le_bytes());
    bv_payload.extend_from_slice(&pack_ver(18, 2, 1).to_le_bytes());
    bv_payload.extend_from_slice(&0u32.to_le_bytes()); // ntools = 0

    let slice = build_macho_slice_with_cmds(
        0x0100_000c,
        0,
        &[
            (LC_UUID, vec![0xAB; 16]),
            (0x32, bv_payload), // LC_BUILD_VERSION
        ],
    );

    let audit = inspect_macho_deep("ShopApp", &slice).unwrap();
    assert_eq!(audit.archs, vec!["arm64"]);
    let hp = audit.headerpad.expect("headerpad must be populated");
    assert_eq!(hp.macho_header_bytes, 32);
    assert_eq!(hp.ncmds, 2);
    assert_eq!(hp.load_commands_end_offset, 32 + hp.sizeofcmds as u64);
    assert_eq!(
        hp.free_headerpad_bytes,
        hp.first_data_offset
            .saturating_sub(hp.load_commands_end_offset)
    );
    assert!(!audit.has_simulator_or_x86_slice);
    assert_eq!(audit.build_versions.len(), 1);
    assert_eq!(
        audit.build_versions[0],
        MachoSliceBuildVersion {
            arch: "arm64".into(),
            platform: "ios".into(),
            platform_id: 2,
            minos: "17.0".into(),
            sdk: "18.2.1".into(),
        }
    );

    let tmp = tempfile::tempdir().unwrap();
    let fpath = tmp.path().join("ShopApp");
    std::fs::write(&fpath, &slice).unwrap();
    let file_bvs = inspect_macho_file_build_versions(&fpath).unwrap();
    assert_eq!(file_bvs, audit.build_versions);
}

#[test]
fn macho_deep_surfaces_fat_universal_build_versions_and_simulator_slice_detection() {
    let make_bv = |plat: u32, minos: u32, sdk: u32| -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&plat.to_le_bytes());
        b.extend_from_slice(&minos.to_le_bytes());
        b.extend_from_slice(&sdk.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b
    };
    let s_dev = build_macho_slice_with_cmds(
        0x0100_000c,
        2, // arm64e
        &[(0x32, make_bv(2, pack_ver(16, 4, 0), pack_ver(18, 0, 0)))],
    );
    let s_sim = build_macho_slice_with_cmds(
        0x0100_000c,
        0, // arm64 ios-simulator!
        &[(0x32, make_bv(7, pack_ver(16, 4, 0), pack_ver(18, 0, 0)))],
    );

    let off1 = 64usize;
    let off2 = (off1 + s_dev.len() + 15) & !15;
    let mut fat = Vec::new();
    fat.extend_from_slice(&FAT_MAGIC.to_be_bytes());
    fat.extend_from_slice(&2u32.to_be_bytes());
    for (cpu, sub, o, l) in [
        (0x0100_000cu32, 2u32, off1, s_dev.len()),
        (0x0100_000cu32, 0u32, off2, s_sim.len()),
    ] {
        fat.extend_from_slice(&cpu.to_be_bytes());
        fat.extend_from_slice(&sub.to_be_bytes());
        fat.extend_from_slice(&(o as u32).to_be_bytes());
        fat.extend_from_slice(&(l as u32).to_be_bytes());
        fat.extend_from_slice(&4u32.to_be_bytes());
    }
    fat.resize(off1, 0);
    fat.extend_from_slice(&s_dev);
    fat.resize(off2, 0);
    fat.extend_from_slice(&s_sim);

    let audit = inspect_macho_deep("UniversalFw", &fat).unwrap();
    //Even without x86_64, `ios-simulator` LC_BUILD_VERSION flags `has_simulator_or_x86_slice`!
    assert!(audit.has_simulator_or_x86_slice);
    assert_eq!(audit.build_versions.len(), 2);
    assert_eq!(audit.build_versions[0].platform, "ios");
    assert_eq!(audit.build_versions[0].arch, "arm64e");
    assert_eq!(audit.build_versions[1].platform, "ios-simulator");
    assert_eq!(audit.build_versions[1].minos, "16.4");
    assert_eq!(audit.build_versions[1].sdk, "18.0");
}

#[test]
fn macho_deep_falls_back_to_legacy_lc_version_min_commands() {
    let mut vmin = Vec::new();
    vmin.extend_from_slice(&pack_ver(15, 0, 0).to_le_bytes());
    vmin.extend_from_slice(&pack_ver(16, 2, 0).to_le_bytes());
    // LC_VERSION_MIN_IPHONEOS = 0x25
    let slice = build_macho_slice_with_cmds(0x0100_000c, 0, &[(0x25, vmin)]);
    let audit = inspect_macho_deep("LegacyFramework", &slice).unwrap();
    assert_eq!(audit.build_versions.len(), 1);
    assert_eq!(audit.build_versions[0].platform, "ios");
    assert_eq!(audit.build_versions[0].minos, "15.0");
    assert_eq!(audit.build_versions[0].sdk, "16.2");
}

#[test]
fn macho_deep_rejects_java_class_cafebabe_and_truncated_inputs() {
    let mut java_class = vec![0u8; 64];
    java_class[0..4].copy_from_slice(&0xcafe_babeu32.to_be_bytes());
    java_class[4..8].copy_from_slice(&55u32.to_be_bytes()); // Java 11 major version = 55 > 16!
    assert!(!is_probably_macho(&java_class));
    assert!(inspect_macho_deep("Main.class", &java_class).is_err());
    assert!(!is_probably_macho(&[0xfe, 0xed, 0xfa]));
}

#[test]
fn macho_deep_counts_encryption_codesign_and_linked_dylibs() {
    let mut enc = Vec::new();
    enc.extend_from_slice(&0x1000u32.to_le_bytes()); // cryptoff
    enc.extend_from_slice(&0x4000u32.to_le_bytes()); // cryptsize
    enc.extend_from_slice(&1u32.to_le_bytes()); // cryptid = 1 (FairPlay encrypted!)
    enc.extend_from_slice(&0u32.to_le_bytes()); // pad

    let mut cs = Vec::new();
    cs.extend_from_slice(&0x8000u32.to_le_bytes());
    cs.extend_from_slice(&4096u32.to_le_bytes());

    let mut dylib = Vec::new();
    dylib.extend_from_slice(&24u32.to_le_bytes()); // name offset = 24
    dylib.extend_from_slice(&0u32.to_le_bytes());
    dylib.extend_from_slice(&0x0001_0000u32.to_le_bytes());
    dylib.extend_from_slice(&0x0001_0000u32.to_le_bytes());
    dylib.extend_from_slice(b"@rpath/CorePayments.framework/CorePayments\0");

    let slice = build_macho_slice_with_cmds(
        0x0100_000c,
        0,
        &[
            (LC_ENCRYPTION_INFO_64, enc),
            (LC_CODE_SIGNATURE, cs),
            (LC_LOAD_DYLIB, dylib.clone()),
            (LC_LOAD_WEAK_DYLIB, dylib), // duplicate path deduplicated!
        ],
    );
    let audit = inspect_macho_deep("App", &slice).unwrap();
    assert!(audit.encrypted);
    assert_eq!(audit.code_signature_bytes, 4096);
    assert_eq!(
        audit.linked_dylibs,
        vec!["@rpath/CorePayments.framework/CorePayments"]
    );
}

#[test]
fn macho_deep_supports_fat64_and_propagates_corrupt_fat_slice_errors() {
    let slice = build_macho_slice_with_cmds(0x0100_000c, 0, &[(LC_UUID, vec![0xCD; 16])]);

    // 1. Valid big-endian FAT_MAGIC_64 (0xcafebabf) parses cleanly.
    let off = 64u64;
    let mut fat64 = Vec::new();
    fat64.extend_from_slice(&FAT_MAGIC_64.to_be_bytes());
    fat64.extend_from_slice(&1u32.to_be_bytes());
    fat64.extend_from_slice(&0x0100_000cu32.to_be_bytes()); // cputype
    fat64.extend_from_slice(&0u32.to_be_bytes()); // cpusubtype
    fat64.extend_from_slice(&off.to_be_bytes()); // offset (u64)
    fat64.extend_from_slice(&(slice.len() as u64).to_be_bytes()); // size (u64)
    fat64.extend_from_slice(&4u32.to_be_bytes()); // align
    fat64.extend_from_slice(&0u32.to_be_bytes()); // reserved
    fat64.resize(off as usize, 0);
    fat64.extend_from_slice(&slice);

    assert!(is_probably_macho(&fat64));
    let audit = inspect_macho_deep("Fat64App", &fat64).unwrap();
    assert_eq!(audit.archs, vec!["arm64"]);
    assert_eq!(audit.fat_slices.len(), 1);
    assert_eq!(audit.fat_slices[0].bytes, slice.len() as u64);

    // 2. Valid little-endian FAT_CIGAM_64 (0xbfbafeca) parses cleanly too.
    let mut fat64_le = Vec::new();
    fat64_le.extend_from_slice(&FAT_CIGAM_64.to_be_bytes());
    fat64_le.extend_from_slice(&1u32.to_le_bytes());
    fat64_le.extend_from_slice(&0x0100_000cu32.to_le_bytes());
    fat64_le.extend_from_slice(&0u32.to_le_bytes());
    fat64_le.extend_from_slice(&off.to_le_bytes());
    fat64_le.extend_from_slice(&(slice.len() as u64).to_le_bytes());
    fat64_le.extend_from_slice(&4u32.to_le_bytes());
    fat64_le.extend_from_slice(&0u32.to_le_bytes());
    fat64_le.resize(off as usize, 0);
    fat64_le.extend_from_slice(&slice);
    assert!(is_probably_macho(&fat64_le));
    let audit_le = inspect_macho_deep("Fat64LeApp", &fat64_le).unwrap();
    assert_eq!(audit_le.archs, vec!["arm64"]);

    // 3. Corrupt Mach-O slice inside a FAT32 binary (oversized `nsects` and truncated slice)
    //    MUST propagate `parse_slice_64` error (never silently swallowed by `let _ = ...`).
    let mut bad_seg_payload = vec![0u8; 64]; // LC_SEGMENT_64 payload after 8-byte lc header -> cmdsize=72
    bad_seg_payload[0..6].copy_from_slice(b"__TEXT");
    bad_seg_payload[56..60].copy_from_slice(&999u32.to_le_bytes()); // nsects = 999 > fits in cmdsize=72
    let bad_slice =
        build_macho_slice_with_cmds(0x0100_000c, 0, &[(LC_SEGMENT_64, bad_seg_payload)]);
    let mut bad_fat = Vec::new();
    bad_fat.extend_from_slice(&FAT_MAGIC.to_be_bytes());
    bad_fat.extend_from_slice(&1u32.to_be_bytes());
    bad_fat.extend_from_slice(&0x0100_000cu32.to_be_bytes());
    bad_fat.extend_from_slice(&0u32.to_be_bytes());
    bad_fat.extend_from_slice(&64u32.to_be_bytes());
    bad_fat.extend_from_slice(&(bad_slice.len() as u32).to_be_bytes());
    bad_fat.extend_from_slice(&4u32.to_be_bytes());
    bad_fat.resize(64, 0);
    bad_fat.extend_from_slice(&bad_slice);
    let err = inspect_macho_deep("CorruptFat", &bad_fat)
        .expect_err("corrupt FAT slice must propagate parse_slice_64 error");
    assert!(err.to_string().contains("nsects"), "{err}");

    let mut trunc_fat = Vec::new();
    trunc_fat.extend_from_slice(&FAT_MAGIC.to_be_bytes());
    trunc_fat.extend_from_slice(&1u32.to_be_bytes());
    trunc_fat.extend_from_slice(&0x0100_000cu32.to_be_bytes());
    trunc_fat.extend_from_slice(&0u32.to_be_bytes());
    trunc_fat.extend_from_slice(&64u32.to_be_bytes());
    trunc_fat.extend_from_slice(&12u32.to_be_bytes()); // < 28 byte minimum Mach-O slice
    trunc_fat.extend_from_slice(&4u32.to_be_bytes());
    trunc_fat.resize(76, 0);
    assert!(
        inspect_macho_deep("TruncFat", &trunc_fat).is_err(),
        "truncated FAT slice must propagate parse_slice_64 error"
    );
}
