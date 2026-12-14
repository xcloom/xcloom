#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
use super::codesign_inspect::contains_subslice;
use super::codesign_inspect::parse_superblob_bytes;
use super::*;
use crate::toolchain::SemanticVersion;
use proptest::prelude::*;
use std::fs;

#[test]
fn checked_segment_nsects_bounds_count_by_cmdsize() {
    assert_eq!(checked_segment_nsects(0, 72, true), Some(0));
    assert_eq!(checked_segment_nsects(1, 152, true), Some(1));
    assert_eq!(checked_segment_nsects(2, 152, true), None);
    assert_eq!(checked_segment_nsects(u32::MAX, 72, true), None);
    assert_eq!(checked_segment_nsects(1, 124, false), Some(1));
    assert_eq!(checked_segment_nsects(2, 124, false), None);
    assert_eq!(
        checked_segment_nsects(0, 40, true),
        None,
        "cmdsize below the segment header"
    );
}

fn fast_proptest_config() -> ProptestConfig {
    ProptestConfig {
        cases: 32,
        max_shrink_iters: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

fn build_thin64_lc_build_version(
    cputype: u32,
    cpusubtype: u32,
    platform_id: u32,
    minos_packed: u32,
    sdk_packed: u32,
) -> Vec<u8> {
    let mut s = Vec::with_capacity(64);
    s.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
    s.extend_from_slice(&cputype.to_le_bytes());
    s.extend_from_slice(&cpusubtype.to_le_bytes());
    s.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    s.extend_from_slice(&1u32.to_le_bytes()); // ncmds = 1
    s.extend_from_slice(&32u32.to_le_bytes()); // sizeofcmds (24 + 1 tool * 8 = 32)
    s.extend_from_slice(&0u32.to_le_bytes());
    s.extend_from_slice(&0u32.to_le_bytes()); // reserved
    s.extend_from_slice(&LC_BUILD_VERSION.to_le_bytes());
    s.extend_from_slice(&32u32.to_le_bytes()); // cmdsize
    s.extend_from_slice(&platform_id.to_le_bytes());
    s.extend_from_slice(&minos_packed.to_le_bytes());
    s.extend_from_slice(&sdk_packed.to_le_bytes());
    s.extend_from_slice(&1u32.to_le_bytes()); // ntools = 1
    s.extend_from_slice(&3u32.to_le_bytes()); // TOOL_LD
    s.extend_from_slice(&0x0400_0000u32.to_le_bytes());
    s
}

#[test]
fn parses_synthetic_fat_arm64_and_arm64_32_uuids() {
    let mut s1 = Vec::new();
    s1.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
    s1.extend_from_slice(&0x0100_000cu32.to_le_bytes()); // arm64
    s1.extend_from_slice(&0u32.to_le_bytes());
    s1.extend_from_slice(&2u32.to_le_bytes());
    s1.extend_from_slice(&1u32.to_le_bytes());
    s1.extend_from_slice(&24u32.to_le_bytes());
    s1.extend_from_slice(&0u32.to_le_bytes());
    s1.extend_from_slice(&0u32.to_le_bytes());
    s1.extend_from_slice(&LC_UUID.to_le_bytes());
    s1.extend_from_slice(&24u32.to_le_bytes());
    s1.extend_from_slice(&[0x11; 16]);

    let mut s2 = Vec::new();
    s2.extend_from_slice(&MH_MAGIC.to_le_bytes());
    s2.extend_from_slice(&0x0200_000cu32.to_le_bytes()); // arm64_32
    s2.extend_from_slice(&1u32.to_le_bytes());
    s2.extend_from_slice(&2u32.to_le_bytes());
    s2.extend_from_slice(&1u32.to_le_bytes());
    s2.extend_from_slice(&24u32.to_le_bytes());
    s2.extend_from_slice(&0u32.to_le_bytes());
    s2.extend_from_slice(&LC_UUID.to_le_bytes());
    s2.extend_from_slice(&24u32.to_le_bytes());
    s2.extend_from_slice(&[0x22; 16]);

    let mut fat = Vec::new();
    fat.extend_from_slice(&FAT_MAGIC.to_be_bytes());
    fat.extend_from_slice(&2u32.to_be_bytes());
    let off1 = 8 + 40;
    let off2 = off1 + s1.len();
    fat.extend_from_slice(&0x0100_000cu32.to_be_bytes());
    fat.extend_from_slice(&0u32.to_be_bytes());
    fat.extend_from_slice(&(off1 as u32).to_be_bytes());
    fat.extend_from_slice(&(s1.len() as u32).to_be_bytes());
    fat.extend_from_slice(&14u32.to_be_bytes());
    fat.extend_from_slice(&0x0200_000cu32.to_be_bytes());
    fat.extend_from_slice(&1u32.to_be_bytes());
    fat.extend_from_slice(&(off2 as u32).to_be_bytes());
    fat.extend_from_slice(&(s2.len() as u32).to_be_bytes());
    fat.extend_from_slice(&14u32.to_be_bytes());
    fat.extend_from_slice(&s1);
    fat.extend_from_slice(&s2);

    let parsed = parse_macho_bytes(&fat).unwrap();
    assert_eq!(parsed.len(), 2);
    assert!(parsed.contains(&MachoUuid {
        uuid: "11111111-1111-1111-1111-111111111111".to_string(),
        arch: "arm64".to_string(),
    }));
    assert!(parsed.contains(&MachoUuid {
        uuid: "22222222-2222-2222-2222-222222222222".to_string(),
        arch: "arm64_32".to_string(),
    }));

    let td = tempfile::tempdir().unwrap();
    let tmp = td.path().join("fat-bin");
    let mut big = fat;
    big.resize(big.len() + 64 * 1024, 0xAA);
    fs::write(&tmp, &big).unwrap();
    let seek_parsed = parse_macho_uuids(&tmp).unwrap();
    assert_eq!(seek_parsed, parsed);
}

#[test]
fn parses_thin64_lc_build_version_from_bytes_and_file() {
    let minos = SemanticVersion::parse("18.0")
        .unwrap()
        .to_macho_packed()
        .unwrap();
    let sdk = SemanticVersion::parse("27.1")
        .unwrap()
        .to_macho_packed()
        .unwrap();
    let thin = build_thin64_lc_build_version(0x0100_000c, 0, PLATFORM_IOS, minos, sdk);

    let from_mem = parse_macho_build_versions(&thin).unwrap();
    assert_eq!(
        from_mem,
        vec![MachoBuildVersion {
            arch: "arm64".into(),
            platform_id: PLATFORM_IOS,
            minos: "18.0".into(),
            sdk: "27.1".into(),
        }]
    );
    assert_eq!(from_mem[0].platform_name(), "ios");

    let td = tempfile::tempdir().unwrap();
    let p = td.path().join("AppThin");
    fs::write(&p, &thin).unwrap();
    let from_disk = macho_file_build_versions(&p).unwrap();
    assert_eq!(from_disk, from_mem);
}

#[test]
fn parses_fat32_and_fat64_universal_build_versions() {
    let s_arm = build_thin64_lc_build_version(
        0x0100_000c,
        2, // arm64e
        PLATFORM_MACOS,
        SemanticVersion::new(14, 0, 0).to_macho_packed().unwrap(),
        SemanticVersion::new(27, 0, 0).to_macho_packed().unwrap(),
    );
    let s_x86 = build_thin64_lc_build_version(
        0x0100_0007,
        3, // x86_64
        PLATFORM_MACOS,
        SemanticVersion::new(13, 5, 2).to_macho_packed().unwrap(),
        SemanticVersion::new(27, 0, 0).to_macho_packed().unwrap(),
    );

    let mut fat64 = Vec::new();
    fat64.extend_from_slice(&FAT_MAGIC_64.to_be_bytes());
    fat64.extend_from_slice(&2u32.to_be_bytes());
    let off1 = (8 + 2 * 32) as u64;
    let off2 = off1 + s_arm.len() as u64;

    fat64.extend_from_slice(&0x0100_000cu32.to_be_bytes());
    fat64.extend_from_slice(&2u32.to_be_bytes());
    fat64.extend_from_slice(&off1.to_be_bytes());
    fat64.extend_from_slice(&(s_arm.len() as u64).to_be_bytes());
    fat64.extend_from_slice(&14u32.to_be_bytes());
    fat64.extend_from_slice(&0u32.to_be_bytes());

    fat64.extend_from_slice(&0x0100_0007u32.to_be_bytes());
    fat64.extend_from_slice(&3u32.to_be_bytes());
    fat64.extend_from_slice(&off2.to_be_bytes());
    fat64.extend_from_slice(&(s_x86.len() as u64).to_be_bytes());
    fat64.extend_from_slice(&12u32.to_be_bytes());
    fat64.extend_from_slice(&0u32.to_be_bytes());

    fat64.extend_from_slice(&s_arm);
    fat64.extend_from_slice(&s_x86);

    let parsed = parse_macho_build_versions(&fat64).unwrap();
    assert_eq!(parsed.len(), 2);
    assert_eq!(
        parsed[0],
        MachoBuildVersion {
            arch: "arm64e".into(),
            platform_id: PLATFORM_MACOS,
            minos: "14.0".into(),
            sdk: "27.0".into(),
        }
    );
    assert_eq!(
        parsed[1],
        MachoBuildVersion {
            arch: "x86_64".into(),
            platform_id: PLATFORM_MACOS,
            minos: "13.5.2".into(),
            sdk: "27.0".into(),
        }
    );

    let td = tempfile::tempdir().unwrap();
    let fp = td.path().join("Fat64App");
    fs::write(&fp, &fat64).unwrap();
    assert_eq!(macho_file_build_versions(&fp).unwrap(), parsed);
}

#[test]
fn parses_legacy_lc_version_min_iphoneos_macosx_tvos_watchos() {
    for (cputype, cmd, expected_plat) in [
        (0x0100_000cu32, LC_VERSION_MIN_MACOSX, PLATFORM_MACOS),
        (0x0100_000cu32, LC_VERSION_MIN_IPHONEOS, PLATFORM_IOS),
        (0x0100_000cu32, LC_VERSION_MIN_TVOS, PLATFORM_TVOS),
        (0x0100_000cu32, LC_VERSION_MIN_WATCHOS, PLATFORM_WATCHOS),
        // Legacy pre-iOS-12 x86_64 slices have no simulator bit on LC_VERSION_MIN_*.
        (0x0100_0007u32, LC_VERSION_MIN_MACOSX, PLATFORM_MACOS),
        (
            0x0100_0007u32,
            LC_VERSION_MIN_IPHONEOS,
            PLATFORM_IOSSIMULATOR,
        ),
        (0x0100_0007u32, LC_VERSION_MIN_TVOS, PLATFORM_TVOSSIMULATOR),
        (
            0x0100_0007u32,
            LC_VERSION_MIN_WATCHOS,
            PLATFORM_WATCHOSSIMULATOR,
        ),
    ] {
        let mut s = Vec::new();
        s.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
        s.extend_from_slice(&cputype.to_le_bytes());
        s.extend_from_slice(&0u32.to_le_bytes());
        s.extend_from_slice(&2u32.to_le_bytes());
        s.extend_from_slice(&1u32.to_le_bytes());
        s.extend_from_slice(&16u32.to_le_bytes());
        s.extend_from_slice(&0u32.to_le_bytes());
        s.extend_from_slice(&0u32.to_le_bytes());
        s.extend_from_slice(&cmd.to_le_bytes());
        s.extend_from_slice(&16u32.to_le_bytes());
        s.extend_from_slice(&((15u32 << 16) | (2u32 << 8)).to_le_bytes());
        s.extend_from_slice(&((16u32 << 16) | (4u32 << 8) | 1u32).to_le_bytes());

        let bvs = parse_macho_build_versions(&s).unwrap();
        assert_eq!(bvs.len(), 1);
        assert_eq!(bvs[0].platform_id, expected_plat);
        assert_eq!(bvs[0].minos, "15.2");
        assert_eq!(bvs[0].sdk, "16.4.1");
    }
}

#[test]
fn rejects_corrupt_or_truncated_macho_buffers() {
    assert!(parse_macho_build_versions(b"short").is_err());
    assert!(parse_macho_build_versions(&[0xdeu8; 40]).is_err());

    let mut trunc = Vec::new();
    trunc.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
    trunc.extend_from_slice(&0x0100_000cu32.to_le_bytes());
    trunc.extend_from_slice(&0u32.to_le_bytes());
    trunc.extend_from_slice(&2u32.to_le_bytes());
    trunc.extend_from_slice(&1u32.to_le_bytes());
    trunc.extend_from_slice(&24u32.to_le_bytes());
    trunc.extend_from_slice(&0u32.to_le_bytes());
    trunc.extend_from_slice(&0u32.to_le_bytes());
    trunc.extend_from_slice(&LC_BUILD_VERSION.to_le_bytes());
    trunc.extend_from_slice(&24u32.to_le_bytes());
    assert!(parse_macho_build_versions(&trunc).is_err());
}

proptest! {
    #![proptest_config(fast_proptest_config())]

    #[test]
    fn prop_macho_thin64_lc_build_version_roundtrip(
        plat_id in 1u32..=12u32,
        min_maj in 10u32..=40u32,
        min_min in 0u32..=15u32,
        min_pat in 0u32..=15u32,
        sdk_maj in 15u32..=40u32,
        sdk_min in 0u32..=15u32,
        sdk_pat in 0u32..=15u32,
    ) {
        let min_v = SemanticVersion::new(min_maj, min_min, min_pat);
        let sdk_v = SemanticVersion::new(sdk_maj, sdk_min, sdk_pat);
        let bytes = build_thin64_lc_build_version(
            0x0100_000c,
            0,
            plat_id,
            min_v.to_macho_packed().unwrap(),
            sdk_v.to_macho_packed().unwrap(),
        );
        let parsed = parse_macho_build_versions(&bytes).unwrap();
        prop_assert_eq!(parsed.len(), 1);
        prop_assert_eq!(parsed[0].platform_id, plat_id);
        prop_assert_eq!(&parsed[0].minos, &min_v.to_string());
        prop_assert_eq!(&parsed[0].sdk, &sdk_v.to_string());
    }

    #[test]
    fn prop_macho_fat32_multi_slice_build_versions(
        ios_min_maj in 15u32..=27u32,
        ios_min_min in 0u32..=9u32,
        sim_min_maj in 15u32..=27u32,
        sim_min_min in 0u32..=9u32,
    ) {
        let s1 = build_thin64_lc_build_version(
            0x0100_000c,
            0,
            PLATFORM_IOS,
            SemanticVersion::new(ios_min_maj, ios_min_min, 0).to_macho_packed().unwrap(),
            SemanticVersion::new(27, 1, 0).to_macho_packed().unwrap(),
        );
        let s2 = build_thin64_lc_build_version(
            0x0100_0007,
            3,
            PLATFORM_IOSSIMULATOR,
            SemanticVersion::new(sim_min_maj, sim_min_min, 0).to_macho_packed().unwrap(),
            SemanticVersion::new(27, 1, 0).to_macho_packed().unwrap(),
        );
        let mut fat = Vec::new();
        fat.extend_from_slice(&FAT_MAGIC.to_be_bytes());
        fat.extend_from_slice(&2u32.to_be_bytes());
        let off1 = 8 + 40;
        let off2 = off1 + s1.len();
        fat.extend_from_slice(&0x0100_000cu32.to_be_bytes());
        fat.extend_from_slice(&0u32.to_be_bytes());
        fat.extend_from_slice(&(off1 as u32).to_be_bytes());
        fat.extend_from_slice(&(s1.len() as u32).to_be_bytes());
        fat.extend_from_slice(&14u32.to_be_bytes());
        fat.extend_from_slice(&0x0100_0007u32.to_be_bytes());
        fat.extend_from_slice(&3u32.to_be_bytes());
        fat.extend_from_slice(&(off2 as u32).to_be_bytes());
        fat.extend_from_slice(&(s2.len() as u32).to_be_bytes());
        fat.extend_from_slice(&12u32.to_be_bytes());
        fat.extend_from_slice(&s1);
        fat.extend_from_slice(&s2);

        let bvs = parse_macho_build_versions(&fat).unwrap();
        prop_assert_eq!(bvs.len(), 2);
        prop_assert_eq!(bvs[0].platform_id, PLATFORM_IOS);
        prop_assert_eq!(&bvs[0].minos, &format!("{ios_min_maj}.{ios_min_min}"));
        prop_assert_eq!(bvs[1].platform_id, PLATFORM_IOSSIMULATOR);
        prop_assert_eq!(&bvs[1].minos, &format!("{sim_min_maj}.{sim_min_min}"));
    }
}

#[test]
fn parses_big_endian_thin32_and_thin64_macho_slices() {
    let mut be64 = Vec::new();
    be64.extend_from_slice(&MH_MAGIC_64.to_be_bytes());
    be64.extend_from_slice(&0x0100_000cu32.to_be_bytes());
    be64.extend_from_slice(&0u32.to_be_bytes());
    be64.extend_from_slice(&2u32.to_be_bytes());
    be64.extend_from_slice(&1u32.to_be_bytes());
    be64.extend_from_slice(&24u32.to_be_bytes());
    be64.extend_from_slice(&0u32.to_be_bytes());
    be64.extend_from_slice(&0u32.to_be_bytes());
    be64.extend_from_slice(&LC_BUILD_VERSION.to_be_bytes());
    be64.extend_from_slice(&24u32.to_be_bytes());
    be64.extend_from_slice(&PLATFORM_XROS.to_be_bytes());
    be64.extend_from_slice(&((2u32 << 16) | (1u32 << 8)).to_be_bytes());
    be64.extend_from_slice(&(27u32 << 16).to_be_bytes());
    be64.extend_from_slice(&0u32.to_be_bytes());

    let parsed = parse_macho_build_versions(&be64).unwrap();
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].platform_id, PLATFORM_XROS);
    assert_eq!(parsed[0].platform_name(), "visionos");
    assert_eq!(parsed[0].minos, "2.1");
    assert_eq!(parsed[0].sdk, "27.0");
}

#[test]
fn parses_zippered_maccatalyst_dual_lc_build_version_slice() {
    let mut s = Vec::new();
    s.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
    s.extend_from_slice(&0x0100_000cu32.to_le_bytes());
    s.extend_from_slice(&0u32.to_le_bytes());
    s.extend_from_slice(&6u32.to_le_bytes());
    s.extend_from_slice(&2u32.to_le_bytes());
    s.extend_from_slice(&48u32.to_le_bytes());
    s.extend_from_slice(&0u32.to_le_bytes());
    s.extend_from_slice(&0u32.to_le_bytes());

    s.extend_from_slice(&LC_BUILD_VERSION.to_le_bytes());
    s.extend_from_slice(&24u32.to_le_bytes());
    s.extend_from_slice(&PLATFORM_MACOS.to_le_bytes());
    s.extend_from_slice(&(14u32 << 16).to_le_bytes());
    s.extend_from_slice(&(27u32 << 16).to_le_bytes());
    s.extend_from_slice(&0u32.to_le_bytes());

    s.extend_from_slice(&LC_BUILD_VERSION.to_le_bytes());
    s.extend_from_slice(&24u32.to_le_bytes());
    s.extend_from_slice(&PLATFORM_MACCATALYST.to_le_bytes());
    s.extend_from_slice(&(17u32 << 16).to_le_bytes());
    s.extend_from_slice(&(27u32 << 16).to_le_bytes());
    s.extend_from_slice(&0u32.to_le_bytes());

    let parsed = parse_macho_build_versions(&s).unwrap();
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].platform_id, PLATFORM_MACOS);
    assert_eq!(parsed[1].platform_id, PLATFORM_MACCATALYST);
}

#[test]
fn parses_dsym_bundle_directory_build_versions_and_uuids() {
    let td = tempfile::tempdir().unwrap();
    let dsym = td.path().join("App.app.dSYM");
    let dwarf_dir = dsym.join("Contents").join("Resources").join("DWARF");
    fs::create_dir_all(&dwarf_dir).unwrap();

    let thin = build_thin64_lc_build_version(
        0x0100_000c,
        0,
        PLATFORM_IOS,
        (17u32 << 16) | (4u32 << 8),
        (27u32 << 16) | (1u32 << 8),
    );
    fs::write(dwarf_dir.join("App"), &thin).unwrap();

    let bvs = macho_file_build_versions(&dsym).unwrap();
    assert_eq!(bvs.len(), 1);
    assert_eq!(bvs[0].minos, "17.4");
    assert_eq!(bvs[0].sdk, "27.1");
}

#[test]
fn macho_archs_falls_back_to_arm64_when_no_uuid_present() {
    let td = tempfile::tempdir().unwrap();
    let p = td.path().join("NoUuidBin");
    let thin =
        build_thin64_lc_build_version(0x0100_000c, 0, PLATFORM_IOS, 17u32 << 16, 27u32 << 16);
    fs::write(&p, &thin).unwrap();
    assert_eq!(macho_archs(&p).unwrap(), vec!["arm64".to_string()]);
}

fn build_bsd_archive(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = b"!<arch>\n".to_vec();
    for (name, data) in members {
        let mut hdr = [b' '; 60];
        let name_bytes = name.as_bytes();
        let copy_len = name_bytes.len().min(16);
        hdr[..copy_len].copy_from_slice(&name_bytes[..copy_len]);
        hdr[16..17].copy_from_slice(b"0"); // mtime
        hdr[28..29].copy_from_slice(b"0"); // uid
        hdr[34..35].copy_from_slice(b"0"); // gid
        hdr[40..46].copy_from_slice(b"100644"); // mode
        let size_s = data.len().to_string();
        hdr[48..48 + size_s.len()].copy_from_slice(size_s.as_bytes());
        hdr[58..60].copy_from_slice(b"`\n");
        out.extend_from_slice(&hdr);
        out.extend_from_slice(data);
        if data.len() % 2 == 1 {
            out.push(b'\n');
        }
    }
    out
}

#[test]
fn parse_macho_archive_or_object_summary_covers_thin_fat_archive_and_rejects_java_class() {
    // 1. Thin 64-bit Mach-O object with LC_BUILD_VERSION
    let thin_arm64 = build_thin64_lc_build_version(
        0x0100_000c,
        0,
        PLATFORM_IOS,
        SemanticVersion::new(18, 0, 0).to_macho_packed().unwrap(),
        SemanticVersion::new(27, 0, 0).to_macho_packed().unwrap(),
    );
    let thin_sum = parse_macho_archive_or_object_summary(&thin_arm64).unwrap();
    assert_eq!(thin_sum.kind, MachoContainerKind::ThinObject);
    assert_eq!(thin_sum.archs, vec!["arm64"]);
    assert_eq!(thin_sum.member_count, 1);
    assert_eq!(thin_sum.slices[0].build_versions.len(), 1);
    assert_eq!(thin_sum.slices[0].build_versions[0].minos, "18.0");

    // 2. BSD `.a` static archive containing two Mach-O object members + `__.SYMDEF SORTED`
    let thin_x86 = build_thin64_lc_build_version(
        0x0100_0007,
        3,
        PLATFORM_IOSSIMULATOR,
        SemanticVersion::new(17, 5, 0).to_macho_packed().unwrap(),
        SemanticVersion::new(27, 0, 0).to_macho_packed().unwrap(),
    );
    let archive = build_bsd_archive(&[
        ("__.SYMDEF SORTED", &[0u8; 8]),
        ("Alpha.o", &thin_arm64),
        ("Beta.o", &thin_x86),
    ]);
    let ar_sum = parse_macho_archive_or_object_summary(&archive).unwrap();
    assert_eq!(ar_sum.kind, MachoContainerKind::StaticArchive);
    assert_eq!(ar_sum.member_count, 2);
    assert_eq!(ar_sum.archs, vec!["arm64", "x86_64"]);
    assert_eq!(ar_sum.slices[0].member_name.as_deref(), Some("Alpha.o"));
    assert_eq!(ar_sum.slices[1].member_name.as_deref(), Some("Beta.o"));

    // 3. Universal FAT static archive wrapping arm64 + x86_64 `.a` slices
    let ar_arm = build_bsd_archive(&[("Core.o", &thin_arm64)]);
    let ar_x86 = build_bsd_archive(&[("Core.o", &thin_x86)]);
    let fat_ar = wrap_fat64(&[(0x0100_000c, 0, &ar_arm), (0x0100_0007, 3, &ar_x86)]);
    let fat_ar_sum = parse_macho_archive_or_object_summary(&fat_ar).unwrap();
    assert_eq!(fat_ar_sum.kind, MachoContainerKind::FatStaticArchive);
    assert_eq!(fat_ar_sum.member_count, 2);
    assert_eq!(fat_ar_sum.archs, vec!["arm64", "x86_64"]);

    // 4. Java `.class` (`0xCAFEBABE`) rejected cleanly
    let mut java_class = vec![0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x34];
    java_class.resize(256, 0x00);
    assert!(parse_macho_archive_or_object_summary(&java_class).is_err());
}

fn fixed_name_16(s: &str) -> [u8; 16] {
    let mut out = [0u8; 16];
    let bytes = s.as_bytes();
    let n = bytes.len().min(16);
    out[..n].copy_from_slice(&bytes[..n]);
    out
}

struct SynthSection<'a> {
    seg: &'a str,
    sect: &'a str,
    data: &'a [u8],
}

struct SynthSym<'a> {
    name: &'a str,
    n_type: u8,
    n_sect: u8,
}

fn build_synthetic_252_macho64(
    cputype: u32,
    cpusubtype: u32,
    dylibs: &[(u32, &str)],
    sections: &[SynthSection<'_>],
    syms: &[SynthSym<'_>],
) -> Vec<u8> {
    build_synthetic_252_macho64_with_pad(cputype, cpusubtype, dylibs, sections, syms, 0)
}

fn build_synthetic_252_macho64_with_pad(
    cputype: u32,
    cpusubtype: u32,
    dylibs: &[(u32, &str)],
    sections: &[SynthSection<'_>],
    syms: &[SynthSym<'_>],
    extra_pad: usize,
) -> Vec<u8> {
    let mut load_cmds = Vec::new();
    let mut ncmds = 0u32;

    for &(cmd, path) in dylibs {
        let mut pbytes = path.as_bytes().to_vec();
        pbytes.push(0);
        let raw_len = 24 + pbytes.len();
        let cmdsize = (raw_len + 7) & !7;
        let mut c = Vec::with_capacity(cmdsize);
        c.extend_from_slice(&cmd.to_le_bytes());
        c.extend_from_slice(&(cmdsize as u32).to_le_bytes());
        c.extend_from_slice(&24u32.to_le_bytes());
        c.extend_from_slice(&0u32.to_le_bytes());
        c.extend_from_slice(&0x0001_0000u32.to_le_bytes());
        c.extend_from_slice(&0x0001_0000u32.to_le_bytes());
        c.extend_from_slice(&pbytes);
        c.resize(cmdsize, 0);
        load_cmds.extend_from_slice(&c);
        ncmds += 1;
    }

    let seg_cmd_bytes: usize = sections
        .iter()
        .map(|s| if s.sect.is_empty() { 72 } else { 72 + 80 })
        .sum();
    let symtab_cmd_bytes = if syms.is_empty() { 0 } else { 24 };
    let sizeofcmds = load_cmds.len() + seg_cmd_bytes + symtab_cmd_bytes;
    let payload_base = (32 + sizeofcmds + extra_pad + 15) & !15;

    let mut payload = Vec::new();
    for s in sections {
        while !payload.len().is_multiple_of(8) {
            payload.push(0);
        }
        let fileoff = (payload_base + payload.len()) as u64;
        let filesize = s.data.len() as u64;
        payload.extend_from_slice(s.data);

        let nsects: u32 = if s.sect.is_empty() { 0 } else { 1 };
        let cmdsize: u32 = if nsects == 0 { 72 } else { 152 };
        load_cmds.extend_from_slice(&LC_SEGMENT_64.to_le_bytes());
        load_cmds.extend_from_slice(&cmdsize.to_le_bytes());
        load_cmds.extend_from_slice(&fixed_name_16(s.seg));
        load_cmds.extend_from_slice(&0x1_0000_0000u64.to_le_bytes());
        load_cmds.extend_from_slice(&filesize.max(0x1000).to_le_bytes());
        load_cmds.extend_from_slice(&fileoff.to_le_bytes());
        load_cmds.extend_from_slice(&filesize.to_le_bytes());
        load_cmds.extend_from_slice(&7u32.to_le_bytes());
        load_cmds.extend_from_slice(&5u32.to_le_bytes());
        load_cmds.extend_from_slice(&nsects.to_le_bytes());
        load_cmds.extend_from_slice(&0u32.to_le_bytes());

        if nsects == 1 {
            load_cmds.extend_from_slice(&fixed_name_16(s.sect));
            load_cmds.extend_from_slice(&fixed_name_16(s.seg));
            load_cmds.extend_from_slice(&0x1_0000_0000u64.to_le_bytes());
            load_cmds.extend_from_slice(&filesize.to_le_bytes());
            load_cmds.extend_from_slice(&(fileoff as u32).to_le_bytes());
            load_cmds.extend_from_slice(&3u32.to_le_bytes());
            load_cmds.extend_from_slice(&0u32.to_le_bytes());
            load_cmds.extend_from_slice(&0u32.to_le_bytes());
            load_cmds.extend_from_slice(&0u32.to_le_bytes());
            load_cmds.extend_from_slice(&0u32.to_le_bytes());
            load_cmds.extend_from_slice(&0u32.to_le_bytes());
            load_cmds.extend_from_slice(&0u32.to_le_bytes());
        }
        ncmds += 1;
    }

    if !syms.is_empty() {
        while !payload.len().is_multiple_of(8) {
            payload.push(0);
        }
        let symoff = (payload_base + payload.len()) as u32;
        let mut strtab = vec![0u8];
        let mut sym_entries = Vec::with_capacity(syms.len() * 16);
        for sym in syms {
            let strx = strtab.len() as u32;
            strtab.extend_from_slice(sym.name.as_bytes());
            strtab.push(0);
            sym_entries.extend_from_slice(&strx.to_le_bytes());
            sym_entries.push(sym.n_type);
            sym_entries.push(sym.n_sect);
            sym_entries.extend_from_slice(&0u16.to_le_bytes());
            sym_entries.extend_from_slice(&0x1_0000_0100u64.to_le_bytes());
        }
        payload.extend_from_slice(&sym_entries);
        let stroff = (payload_base + payload.len()) as u32;
        let strsize = strtab.len() as u32;
        payload.extend_from_slice(&strtab);

        load_cmds.extend_from_slice(&LC_SYMTAB.to_le_bytes());
        load_cmds.extend_from_slice(&24u32.to_le_bytes());
        load_cmds.extend_from_slice(&symoff.to_le_bytes());
        load_cmds.extend_from_slice(&(syms.len() as u32).to_le_bytes());
        load_cmds.extend_from_slice(&stroff.to_le_bytes());
        load_cmds.extend_from_slice(&strsize.to_le_bytes());
        ncmds += 1;
    }

    assert_eq!(load_cmds.len(), sizeofcmds);
    let mut bin = Vec::with_capacity(payload_base + payload.len());
    bin.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
    bin.extend_from_slice(&cputype.to_le_bytes());
    bin.extend_from_slice(&cpusubtype.to_le_bytes());
    bin.extend_from_slice(&2u32.to_le_bytes());
    bin.extend_from_slice(&ncmds.to_le_bytes());
    bin.extend_from_slice(&(sizeofcmds as u32).to_le_bytes());
    bin.extend_from_slice(&0u32.to_le_bytes());
    bin.extend_from_slice(&0u32.to_le_bytes());
    bin.extend_from_slice(&load_cmds);
    bin.resize(payload_base, 0);
    bin.extend_from_slice(&payload);
    bin
}

fn wrap_fat64(slices: &[(u32, u32, &[u8])]) -> Vec<u8> {
    let mut fat = Vec::new();
    fat.extend_from_slice(&FAT_MAGIC_64.to_be_bytes());
    fat.extend_from_slice(&(slices.len() as u32).to_be_bytes());
    let mut cur_off = (8 + slices.len() * 32) as u64;
    for &(cpu, sub, bytes) in slices {
        cur_off = (cur_off + 15) & !15;
        fat.extend_from_slice(&cpu.to_be_bytes());
        fat.extend_from_slice(&sub.to_be_bytes());
        fat.extend_from_slice(&cur_off.to_be_bytes());
        fat.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        fat.extend_from_slice(&4u32.to_be_bytes());
        fat.extend_from_slice(&0u32.to_be_bytes());
        cur_off += bytes.len() as u64;
    }
    for &(_, _, bytes) in slices {
        while !fat.len().is_multiple_of(16) {
            fat.push(0);
        }
        fat.extend_from_slice(bytes);
    }
    fat
}

#[test]
fn appstore_252_clean_thin_and_fat64_release_binaries_have_zero_findings() {
    let clean_arm64 = build_synthetic_252_macho64(
        0x0100_000c,
        0,
        &[(LC_LOAD_DYLIB, "/usr/lib/libSystem.B.dylib")],
        &[
            SynthSection {
                seg: "__TEXT",
                sect: "__text",
                data: &[0xc0, 0x03, 0x5f, 0xd6],
            },
            SynthSection {
                seg: "__TEXT",
                sect: "__cstring",
                data: b"ContentView\0AppMain\0",
            },
            SynthSection {
                seg: "__DATA",
                sect: "__data",
                data: &[0u8; 16],
            },
        ],
        &[
            SynthSym {
                name: "_$s4Main8renderTXyyF",
                n_type: 0x0f,
                n_sect: 1,
            },
            SynthSym {
                name: "_main",
                n_type: 0x0f,
                n_sect: 1,
            },
        ],
    );
    assert!(scan_macho_appstore_252_markers(&clean_arm64)
        .unwrap()
        .is_empty());

    let clean_arm64e = build_synthetic_252_macho64(
        0x0100_000c,
        2,
        &[(
            LC_LOAD_DYLIB,
            "/System/Library/Frameworks/SwiftUI.framework/SwiftUI",
        )],
        &[],
        &[],
    );
    let fat64 = wrap_fat64(&[
        (0x0100_000c, 0, &clean_arm64),
        (0x0100_000c, 2, &clean_arm64e),
    ]);
    assert!(scan_macho_appstore_252_markers(&fat64).unwrap().is_empty());
}

#[test]
fn appstore_252_detects_forbidden_dylib_load_commands_across_all_variants() {
    for (cmd, lib) in [
        (LC_LOAD_DYLIB, "@rpath/XCLoomHotAgent.dylib"),
        (
            LC_LOAD_WEAK_DYLIB,
            "@executable_path/Frameworks/libXCLoomDeviceProbe.dylib",
        ),
        (
            LC_REEXPORT_DYLIB,
            "@rpath/XCLoomHotAgent.framework/XCLoomHotAgent",
        ),
        (LC_LAZY_LOAD_DYLIB, "@rpath/XCLoomDeviceRunner.dylib"),
        (
            LC_LOAD_DYLIB,
            "@executable_path/Frameworks/libXCLoomHotKernel.dylib",
        ),
    ] {
        let bin = build_synthetic_252_macho64(0x0100_000c, 0, &[(cmd, lib)], &[], &[]);
        let findings = scan_macho_appstore_252_markers(&bin).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].kind, "dylib_load");
        assert!(findings[0].detail.contains(lib));
    }
}

#[test]
fn appstore_252_detects_symtab_hot_symbols_and_swift_implicit_dynamic_data_tx() {
    let bin = build_synthetic_252_macho64(
        0x0100_000c,
        0,
        &[],
        &[
            SynthSection {
                seg: "__TEXT",
                sect: "__text",
                data: &[0xc0, 0x03, 0x5f, 0xd6],
            },
            SynthSection {
                seg: "__DATA",
                sect: "__data",
                data: &[0u8; 32],
            },
            SynthSection {
                seg: "__DATA_CONST",
                sect: "__const",
                data: &[0u8; 16],
            },
        ],
        &[
            SynthSym {
                name: "_xcloom_hot_rebind_macho",
                n_type: 0x0f,
                n_sect: 1,
            },
            SynthSym {
                name: "_OBJC_CLASS_$_XCLoomHotPatch_HomeView",
                n_type: 0x0f,
                n_sect: 2,
            },
            SynthSym {
                name: "_$s4Main11ContentViewV4bodyQrvgTX",
                n_type: 0x0f,
                n_sect: 2,
            },
            SynthSym {
                name: "_$s4Main11ContentViewV4bodyQrvgTx",
                n_type: 0x0f,
                n_sect: 3,
            },
        ],
    );
    let findings = scan_macho_appstore_252_markers(&bin).unwrap();
    assert_eq!(findings.len(), 4);
    assert!(findings
        .iter()
        .any(|f| f.kind == "symtab_hot_symbol" && f.detail.contains("xcloom_hot_rebind")));
    assert!(findings
        .iter()
        .any(|f| f.kind == "symtab_hot_symbol" && f.detail.contains("XCLoomHotPatch_")));
    assert!(findings
        .iter()
        .any(|f| f.kind == "swift_implicit_dynamic" && f.detail.contains("TX")));
    assert!(findings
        .iter()
        .any(|f| f.kind == "swift_implicit_dynamic" && f.detail.contains("Tx")));
}

#[test]
fn appstore_252_detects_fat64_second_slice_stripped_symtab_and_stripped_sections() {
    let clean_first = build_synthetic_252_macho64(
        0x0100_000c,
        0,
        &[(LC_LOAD_DYLIB, "/usr/lib/libSystem.B.dylib")],
        &[SynthSection {
            seg: "__TEXT",
            sect: "__cstring",
            data: b"ReleaseApp\0",
        }],
        &[],
    );

    let dirty_second = build_synthetic_252_macho64(
        0x0100_000c,
        2,
        &[],
        &[
            SynthSection {
                seg: "__TEXT",
                sect: "__objc_classname",
                data: b"XCLoomDeviceAppHotAgent\0",
            },
            SynthSection {
                seg: "__DATA",
                sect: "",
                data: b"POST /reload_dylib\0xcloom_last_rebound_swift_count\0xcloom_hot_agent_start_on_port\0",
            },
        ],
        &[],
    );

    let fat64 = wrap_fat64(&[
        (0x0100_000c, 0, &clean_first),
        (0x0100_000c, 2, &dirty_second),
    ]);
    let findings = scan_macho_appstore_252_markers(&fat64).unwrap();
    assert_eq!(findings.len(), 4);
    for f in &findings {
        assert_eq!(f.kind, "section_marker");
        assert!(
            f.detail.starts_with("[arm64e]"),
            "expected second-slice [arm64e] attribution, got: {}",
            f.detail
        );
    }

    let td = tempfile::tempdir().unwrap();
    let disk_path = td.path().join("UniversalFat64App");
    fs::write(&disk_path, &fat64).unwrap();
    let disk_findings = scan_macho_file_appstore_252_markers(&disk_path).unwrap();
    assert_eq!(disk_findings, findings);
}

#[test]
fn appstore_252_rejects_corrupt_out_of_bounds_symtab_and_section_offsets() {
    let mut corrupt = Vec::new();
    corrupt.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
    corrupt.extend_from_slice(&0x0100_000cu32.to_le_bytes());
    corrupt.extend_from_slice(&0u32.to_le_bytes());
    corrupt.extend_from_slice(&2u32.to_le_bytes());
    corrupt.extend_from_slice(&1u32.to_le_bytes());
    corrupt.extend_from_slice(&24u32.to_le_bytes());
    corrupt.extend_from_slice(&0u32.to_le_bytes());
    corrupt.extend_from_slice(&0u32.to_le_bytes());
    corrupt.extend_from_slice(&LC_SYMTAB.to_le_bytes());
    corrupt.extend_from_slice(&24u32.to_le_bytes());
    corrupt.extend_from_slice(&999_999u32.to_le_bytes());
    corrupt.extend_from_slice(&10u32.to_le_bytes());
    corrupt.extend_from_slice(&0u32.to_le_bytes());
    corrupt.extend_from_slice(&0u32.to_le_bytes());

    assert!(scan_macho_appstore_252_markers(&corrupt).is_err());
}

#[test]
fn appstore_252_scans_thin32_watchos_slice_inside_fat32_container() {
    let cstr = b"xcloom_hot_agent_start_on_port\0\0";
    let sizeofcmds: u32 = (56 + 68) + 24;
    let sect_off: u32 = 28 + sizeofcmds;
    let sym_off: u32 = sect_off + cstr.len() as u32;
    let str_tab = b"\0_xcloom_hot_agent_init\0";
    let str_off: u32 = sym_off + 12;

    let mut s32 = Vec::new();
    s32.extend_from_slice(&MH_MAGIC.to_le_bytes());
    s32.extend_from_slice(&0x0200_000cu32.to_le_bytes());
    s32.extend_from_slice(&1u32.to_le_bytes());
    s32.extend_from_slice(&2u32.to_le_bytes());
    s32.extend_from_slice(&2u32.to_le_bytes());
    s32.extend_from_slice(&sizeofcmds.to_le_bytes());
    s32.extend_from_slice(&0u32.to_le_bytes());

    s32.extend_from_slice(&LC_SEGMENT.to_le_bytes());
    s32.extend_from_slice(&124u32.to_le_bytes());
    s32.extend_from_slice(&fixed_name_16("__TEXT"));
    s32.extend_from_slice(&0x4000u32.to_le_bytes());
    s32.extend_from_slice(&0x1000u32.to_le_bytes());
    s32.extend_from_slice(&sect_off.to_le_bytes());
    s32.extend_from_slice(&(cstr.len() as u32).to_le_bytes());
    s32.extend_from_slice(&7u32.to_le_bytes());
    s32.extend_from_slice(&5u32.to_le_bytes());
    s32.extend_from_slice(&1u32.to_le_bytes());
    s32.extend_from_slice(&0u32.to_le_bytes());

    s32.extend_from_slice(&fixed_name_16("__cstring"));
    s32.extend_from_slice(&fixed_name_16("__TEXT"));
    s32.extend_from_slice(&0x4000u32.to_le_bytes());
    s32.extend_from_slice(&(cstr.len() as u32).to_le_bytes());
    s32.extend_from_slice(&sect_off.to_le_bytes());
    s32.extend_from_slice(&2u32.to_le_bytes());
    s32.extend_from_slice(&0u32.to_le_bytes());
    s32.extend_from_slice(&0u32.to_le_bytes());
    s32.extend_from_slice(&0u32.to_le_bytes());
    s32.extend_from_slice(&0u32.to_le_bytes());
    s32.extend_from_slice(&0u32.to_le_bytes());

    s32.extend_from_slice(&LC_SYMTAB.to_le_bytes());
    s32.extend_from_slice(&24u32.to_le_bytes());
    s32.extend_from_slice(&sym_off.to_le_bytes());
    s32.extend_from_slice(&1u32.to_le_bytes());
    s32.extend_from_slice(&str_off.to_le_bytes());
    s32.extend_from_slice(&(str_tab.len() as u32).to_le_bytes());

    s32.extend_from_slice(cstr);
    s32.extend_from_slice(&1u32.to_le_bytes());
    s32.push(0x0f);
    s32.push(1);
    s32.extend_from_slice(&0u16.to_le_bytes());
    s32.extend_from_slice(&0x4000u32.to_le_bytes());
    s32.extend_from_slice(str_tab);

    let mut fat32 = Vec::new();
    fat32.extend_from_slice(&FAT_MAGIC.to_be_bytes());
    fat32.extend_from_slice(&1u32.to_be_bytes());
    fat32.extend_from_slice(&0x0200_000cu32.to_be_bytes());
    fat32.extend_from_slice(&1u32.to_be_bytes());
    fat32.extend_from_slice(&28u32.to_be_bytes());
    fat32.extend_from_slice(&(s32.len() as u32).to_be_bytes());
    fat32.extend_from_slice(&4u32.to_be_bytes());
    fat32.extend_from_slice(&s32);

    let findings = scan_macho_appstore_252_markers(&fat32).unwrap();
    assert_eq!(findings.len(), 2);
    assert!(findings
        .iter()
        .any(|f| f.kind == "section_marker" && f.detail.contains("[arm64_32]")));
    assert!(findings
        .iter()
        .any(|f| f.kind == "symtab_hot_symbol" && f.detail.contains("xcloom_hot_agent")));
}

#[test]
fn appstore_252_scans_dsym_bundle_directory_and_deduplicates_identical_markers() {
    let td = tempfile::tempdir().unwrap();
    let dsym = td.path().join("HotApp.app.dSYM");
    let dwarf_dir = dsym.join("Contents").join("Resources").join("DWARF");
    fs::create_dir_all(&dwarf_dir).unwrap();

    let dirty = build_synthetic_252_macho64(
        0x0100_000c,
        0,
        &[],
        &[SynthSection {
            seg: "__TEXT",
            sect: "__cstring",
            data: b"xcloom_hot_agent_start_on_port\0xcloom_hot_agent_start_on_port\0",
        }],
        &[],
    );
    fs::write(dwarf_dir.join("HotApp"), &dirty).unwrap();

    let findings = scan_macho_file_appstore_252_markers(&dsym).unwrap();
    assert_eq!(findings.len(), 1);
    assert!(findings[0]
        .detail
        .contains("xcloom_hot_agent_start_on_port"));
}

fn build_superblob_with_cd_and_entitlements(team_id: &str, ent_bytes: Option<&[u8]>) -> Vec<u8> {
    let mut cd = Vec::new();
    cd.extend_from_slice(&CSMAGIC_CODEDIRECTORY.to_be_bytes());
    cd.extend_from_slice(&0u32.to_be_bytes());
    cd.extend_from_slice(&0x0002_0400u32.to_be_bytes());
    cd.resize(48, 0);
    let ident_off = 52u32;
    let team_off = if team_id.is_empty() {
        0u32
    } else {
        52 + "dev.xcloom.app\0".len() as u32
    };
    cd[20..24].copy_from_slice(&ident_off.to_be_bytes());
    cd.extend_from_slice(&team_off.to_be_bytes());
    cd.extend_from_slice(b"dev.xcloom.app\0");
    if !team_id.is_empty() {
        cd.extend_from_slice(team_id.as_bytes());
        cd.push(0);
    }
    let cd_len = cd.len() as u32;
    cd[4..8].copy_from_slice(&cd_len.to_be_bytes());

    let ent_blob = ent_bytes.map(|raw| {
        let mut b = Vec::with_capacity(8 + raw.len());
        b.extend_from_slice(&CSMAGIC_EMBEDDED_ENTITLEMENTS.to_be_bytes());
        b.extend_from_slice(&((8 + raw.len()) as u32).to_be_bytes());
        b.extend_from_slice(raw);
        b
    });

    let count: u32 = if ent_blob.is_some() { 2 } else { 1 };
    let cd_off: u32 = 12 + count * 8;
    let ent_off: u32 = cd_off + cd.len() as u32;
    let total_len: u32 = ent_off + ent_blob.as_ref().map_or(0, |b| b.len() as u32);

    let mut sb = Vec::with_capacity(total_len as usize);
    sb.extend_from_slice(&CSMAGIC_EMBEDDED_SIGNATURE.to_be_bytes());
    sb.extend_from_slice(&total_len.to_be_bytes());
    sb.extend_from_slice(&count.to_be_bytes());
    sb.extend_from_slice(&CSSLOT_CODEDIRECTORY.to_be_bytes());
    sb.extend_from_slice(&cd_off.to_be_bytes());
    if ent_blob.is_some() {
        sb.extend_from_slice(&CSSLOT_ENTITLEMENTS.to_be_bytes());
        sb.extend_from_slice(&ent_off.to_be_bytes());
    }
    sb.extend_from_slice(&cd);
    if let Some(eb) = ent_blob {
        sb.extend_from_slice(&eb);
    }
    sb
}

fn build_signed_thin64_slice(
    cputype: u32,
    cpusubtype: u32,
    big_endian: bool,
    superblob: Option<&[u8]>,
) -> Vec<u8> {
    let w32 = |v: u32| -> [u8; 4] {
        if big_endian {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        }
    };
    let ncmds: u32 = if superblob.is_some() { 1 } else { 0 };
    let sizeofcmds: u32 = if superblob.is_some() { 16 } else { 0 };
    let cs_off: u32 = 64;
    let mut s = Vec::new();
    if big_endian {
        s.extend_from_slice(&MH_MAGIC_64.to_be_bytes());
    } else {
        s.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
    }
    s.extend_from_slice(&w32(cputype));
    s.extend_from_slice(&w32(cpusubtype));
    s.extend_from_slice(&w32(2));
    s.extend_from_slice(&w32(ncmds));
    s.extend_from_slice(&w32(sizeofcmds));
    s.extend_from_slice(&w32(0));
    s.extend_from_slice(&w32(0));
    if let Some(sb) = superblob {
        s.extend_from_slice(&w32(LC_CODE_SIGNATURE));
        s.extend_from_slice(&w32(16));
        s.extend_from_slice(&w32(cs_off));
        s.extend_from_slice(&w32(sb.len() as u32));
        s.resize(cs_off as usize, 0);
        s.extend_from_slice(sb);
    }
    s
}

#[test]
fn superblob_extractor_handles_multi_slice_fat64_binary_plist_endianness_and_get_task_allow_union()
{
    let td = tempfile::tempdir().unwrap();

    let mut x86_dict = plist::Dictionary::new();
    x86_dict.insert("get-task-allow".into(), plist::Value::Boolean(false));
    let mut x86_xml = Vec::new();
    plist::Value::Dictionary(x86_dict)
        .to_writer_xml(&mut x86_xml)
        .unwrap();
    let sb_x86 = build_superblob_with_cd_and_entitlements("X86TEAM111", Some(&x86_xml));
    let slice_x86 = build_signed_thin64_slice(0x0100_0007, 3, false, Some(&sb_x86));

    let mut arm_dict = plist::Dictionary::new();
    arm_dict.insert("get-task-allow".into(), plist::Value::Boolean(true));
    arm_dict.insert(
        "application-identifier".into(),
        plist::Value::String("ARMTEAM999.dev.xcloom.app".into()),
    );
    let mut arm_bplist = Vec::new();
    plist::Value::Dictionary(arm_dict.clone())
        .to_writer_binary(&mut arm_bplist)
        .unwrap();
    assert!(arm_bplist.starts_with(b"bplist00"));
    let sb_arm = build_superblob_with_cd_and_entitlements("ARMTEAM999", Some(&arm_bplist));
    let slice_arm = build_signed_thin64_slice(0x0100_000c, 2, true, Some(&sb_arm));

    let fat64 = wrap_fat64(&[(0x0100_0007, 3, &slice_x86), (0x0100_000c, 2, &slice_arm)]);
    let bin_path = td.path().join("UniversalSignedApp");
    fs::write(&bin_path, &fat64).unwrap();

    assert!(is_macho_or_fat_file(&bin_path));
    assert_eq!(
        macho_file_archs(&bin_path).unwrap(),
        vec!["arm64e".to_string(), "x86_64".to_string()]
    );

    let meta = extract_macho_superblob_metadata(&bin_path)
        .unwrap()
        .expect("expected CS_SuperBlob metadata");
    assert_eq!(meta.team_id, "ARMTEAM999");
    assert!(meta.any_get_task_allow);
    assert_eq!(meta.all_entitlements.len(), 2);
    assert_eq!(meta.entitlements, Some(arm_dict));

    let mut mac_dbg = plist::Dictionary::new();
    mac_dbg.insert(
        "com.apple.security.get-task-allow".into(),
        plist::Value::Boolean(true),
    );
    let mut mac_bplist = Vec::new();
    plist::Value::Dictionary(mac_dbg)
        .to_writer_binary(&mut mac_bplist)
        .unwrap();
    let sb_mac_dbg = build_superblob_with_cd_and_entitlements("ARMTEAM999", Some(&mac_bplist));
    let slice_x86_dbg = build_signed_thin64_slice(0x0100_0007, 3, false, Some(&sb_mac_dbg));
    let slice_arm_clean = build_signed_thin64_slice(0x0100_000c, 0, false, Some(&sb_x86));
    let fat_rev = wrap_fat64(&[
        (0x0100_000c, 0, &slice_arm_clean),
        (0x0100_0007, 3, &slice_x86_dbg),
    ]);
    let rev_path = td.path().join("RevApp");
    fs::write(&rev_path, &fat_rev).unwrap();
    let rev_meta = extract_macho_superblob_metadata(&rev_path)
        .unwrap()
        .unwrap();
    assert!(rev_meta.any_get_task_allow);
}

#[test]
fn java_class_0xcafebabe_disambiguated_and_rejected_by_macho_inspectors() {
    let td = tempfile::tempdir().unwrap();

    let mut java8_class = Vec::new();
    java8_class.extend_from_slice(&0xCAFE_BABEu32.to_be_bytes());
    java8_class.extend_from_slice(&0u16.to_be_bytes());
    java8_class.extend_from_slice(&52u16.to_be_bytes());
    java8_class.resize(2048, 0x0A);
    let j8_path = td.path().join(" embedded.class ");
    fs::write(&j8_path, &java8_class).unwrap();

    assert!(!is_macho_or_fat_file(&j8_path));
    assert!(macho_file_archs(&j8_path).is_err());
    assert!(extract_macho_superblob_metadata(&j8_path).is_err());

    let mut fake_fat = Vec::new();
    fake_fat.extend_from_slice(&0xCAFE_BABEu32.to_be_bytes());
    fake_fat.extend_from_slice(&1u32.to_be_bytes());
    fake_fat.extend_from_slice(&0x0100_000cu32.to_be_bytes());
    fake_fat.extend_from_slice(&0u32.to_be_bytes());
    fake_fat.extend_from_slice(&64u32.to_be_bytes());
    fake_fat.extend_from_slice(&64u32.to_be_bytes());
    fake_fat.extend_from_slice(&4u32.to_be_bytes());
    fake_fat.resize(128, 0x55);
    let fake_path = td.path().join("FakeFat.class");
    fs::write(&fake_path, &fake_fat).unwrap();

    assert!(!is_macho_or_fat_file(&fake_path));
    assert!(macho_file_archs(&fake_path).is_err());
    assert!(extract_macho_superblob_metadata(&fake_path).is_err());
}

#[test]
fn appstore_252_flags_stripped_swift5_replace_sections_and_tunnel_agent_markers() {
    let stripped_dyn = build_synthetic_252_macho64(
        0x0100_000c,
        0,
        &[],
        &[
            SynthSection {
                seg: "__TEXT",
                sect: "__swift5_replace",
                data: &[0x01, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00],
            },
            SynthSection {
                seg: "__TEXT",
                sect: "__swift5_acfuncs",
                data: &[0x02, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00],
            },
            SynthSection {
                seg: "__TEXT",
                sect: "__cstring",
                data: b"XCLoomEdgeTunnelClient\0xcloom-e2ee-v1\0",
            },
        ],
        &[SynthSym {
            name: "_xcloom_last_rebound_swift_count",
            n_type: 0x0f,
            n_sect: 1,
        }],
    );
    let findings = scan_macho_appstore_252_markers(&stripped_dyn).unwrap();
    assert!(findings
        .iter()
        .any(|f| f.kind == "swift_dynamic_replacement_section"
            && f.detail.contains("__swift5_replace")));
    assert!(!findings
        .iter()
        .any(|f| f.detail.contains("__swift5_acfuncs")));
    assert!(findings
        .iter()
        .any(|f| f.kind == "section_marker" && f.detail.contains("XCLoomEdgeTunnelClient")));
    assert!(findings
        .iter()
        .any(|f| f.kind == "section_marker" && f.detail.contains("xcloom-e2ee-v1")));
    assert!(findings
        .iter()
        .any(|f| f.kind == "symtab_hot_symbol" && f.detail.contains("_xcloom_last_rebound")));
}

#[test]
fn der_entitlements_0xfade7172_decoded_strictly_and_cross_checked_against_xml_slot() {
    let key_tlv = {
        let k = b"get-task-allow";
        let mut v = vec![0x0c, k.len() as u8];
        v.extend_from_slice(k);
        v
    };
    let make_der = |bool_byte: u8| -> Vec<u8> {
        let mut pair_body = key_tlv.clone();
        pair_body.extend_from_slice(&[0x01, 0x01, bool_byte]);
        let mut pair = vec![0x30, pair_body.len() as u8];
        pair.extend_from_slice(&pair_body);
        let mut ctx = vec![0xb0, pair.len() as u8];
        ctx.extend_from_slice(&ctx.clone()[..0]);
        ctx.extend_from_slice(&pair);
        let mut outer_body = vec![0x02, 0x01, 0x01];
        outer_body.extend_from_slice(&ctx);
        let mut out = vec![0x70, outer_body.len() as u8];
        out.extend_from_slice(&outer_body);
        out
    };

    let der_true = make_der(0xff);
    let d_true = decode_der_entitlements_to_plist(&der_true).unwrap();
    assert_eq!(
        d_true.get("get-task-allow").and_then(|v| v.as_boolean()),
        Some(true)
    );

    let der_false = make_der(0x00);
    let d_false = decode_der_entitlements_to_plist(&der_false).unwrap();
    assert_eq!(
        d_false.get("get-task-allow").and_then(|v| v.as_boolean()),
        Some(false)
    );

    assert!(decode_der_entitlements_to_plist(&make_der(0x01)).is_err());
    assert!(decode_der_entitlements_to_plist(&der_true[..der_true.len() - 1]).is_err());
    let mut trailing = der_false.clone();
    trailing.push(0x00);
    assert!(decode_der_entitlements_to_plist(&trailing).is_err());

    // Non-canonical encodings are rejected, not normalized: a long-form length below 128, an
    // indefinite length, and an INTEGER with a redundant leading zero.
    let long_form = [&[0x70, 0x81][..], &der_true[1..]].concat();
    assert!(decode_der_entitlements_to_plist(&long_form).is_err());
    let indefinite = [&[0x70, 0x80][..], &der_true[2..], &[0x00, 0x00][..]].concat();
    assert!(decode_der_entitlements_to_plist(&indefinite).is_err());
    let mut padded_version = der_true.clone();
    padded_version[1] += 1;
    padded_version.splice(2..5, [0x02, 0x02, 0x00, 0x01]);
    assert!(decode_der_entitlements_to_plist(&padded_version).is_err());
    let mut v2 = der_true.clone();
    v2[4] = 0x02;
    assert!(
        decode_der_entitlements_to_plist(&v2).is_ok(),
        "version 2 is accepted"
    );

    let mut xml_clean = plist::Dictionary::new();
    xml_clean.insert("beta-reports-active".into(), plist::Value::Boolean(true));
    assert!(verify_xml_and_der_entitlements_consistency(&xml_clean, &d_true).is_err());
    assert!(verify_xml_and_der_entitlements_consistency(&d_false, &d_true).is_err());
    assert!(verify_xml_and_der_entitlements_consistency(&d_false, &d_false).is_ok());
}

#[test]
fn appstore_252_benign_reload_dylib_string_without_agent_markers_passes() {
    let benign = build_synthetic_252_macho64(
        0x0100_000c,
        0,
        &[(LC_LOAD_DYLIB, "/usr/lib/libSystem.B.dylib")],
        &[
            SynthSection {
                seg: "__TEXT",
                sect: "__cstring",
                data: b"POST /reload_dylib\0hotpatch\0",
            },
            SynthSection {
                seg: "__DATA",
                sect: "",
                data: b"reload_dylib\0",
            },
        ],
        &[SynthSym {
            name: "_reload_dylib_handler",
            n_type: 0x0f,
            n_sect: 1,
        }],
    );
    let findings = scan_macho_appstore_252_markers(&benign).unwrap();
    assert!(findings.is_empty(), "benign binary flagged: {findings:?}");

    let agent = build_synthetic_252_macho64(
        0x0100_000c,
        0,
        &[],
        &[SynthSection {
            seg: "__TEXT",
            sect: "__cstring",
            data: b"POST /reload_dylib\0XCLoomHotAgent\0",
        }],
        &[],
    );
    let findings = scan_macho_appstore_252_markers(&agent).unwrap();
    assert_eq!(findings.len(), 2, "{findings:?}");
    assert!(findings.iter().all(|f| f.kind == "section_marker"));
    assert!(findings.iter().any(|f| f.detail.contains("'reload_dylib'")));
    assert!(findings
        .iter()
        .any(|f| f.detail.contains("'XCLoomHotAgent'")));
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
struct ToolBuiltFixtures {
    benign_clang_dylib: Option<Vec<u8>>,
    hot_rebind_agent_dylib: Option<Vec<u8>>,
    distributed_actor_dylib: Option<Vec<u8>>,
    dynamic_replacement_dylib: Option<Vec<u8>>,
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
fn tool_built_fixtures() -> &'static ToolBuiltFixtures {
    use std::process::Command;
    use std::sync::OnceLock;
    static FIX: OnceLock<ToolBuiltFixtures> = OnceLock::new();
    FIX.get_or_init(|| {
        let td = tempfile::tempdir().unwrap();
        let build = |tool: &str, src_name: &str, src: &str, extra: &[&str]| -> Option<Vec<u8>> {
            let src_path = td.path().join(src_name);
            fs::write(&src_path, src).ok()?;
            let out = td.path().join(format!("{src_name}.dylib"));
            let st = Command::new("xcrun")
                .arg(tool)
                .args(extra)
                .arg("-target")
                .arg("arm64-apple-macos14")
                .arg(&src_path)
                .arg("-o")
                .arg(&out)
                .output()
                .ok()?;
            if !st.status.success() {
                return None;
            }
            fs::read(&out).ok()
        };
        ToolBuiltFixtures {
            benign_clang_dylib: build(
                "clang",
                "benign.c",
                "const char *route = \"POST /reload_dylib\";\nconst char *other = \"hotpatch\";\nint reload_dylib_count(void) { return 1; }\n",
                &["-dynamiclib", "-O1"],
            ),
            hot_rebind_agent_dylib: build(
                "clang",
                "xcloom_hot_rebind.c",
                XCLOOM_HOT_REBIND_C,
                &["-dynamiclib", "-O1", "-w", "-lobjc"],
            ),
            distributed_actor_dylib: build(
                "swiftc",
                "Greeter.swift",
                "import Distributed\ndistributed actor Greeter {\n    typealias ActorSystem = LocalTestingDistributedActorSystem\n    distributed func hi() -> String { \"hi\" }\n}\n",
                &["-emit-library", "-parse-as-library", "-O"],
            ),
            dynamic_replacement_dylib: build(
                "swiftc",
                "Replace.swift",
                "public struct Thing {\n    public init() {}\n    public dynamic func name() -> String { \"a\" }\n}\nextension Thing {\n    @_dynamicReplacement(for: name()) func name2() -> String { \"b\" }\n}\n",
                &["-emit-library", "-parse-as-library", "-O"],
            ),
        }
    })
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn appstore_252_real_clang_benign_binary_passes_and_real_hot_rebind_agent_is_flagged() {
    let fx = tool_built_fixtures();
    let benign = fx
        .benign_clang_dylib
        .as_ref()
        .expect("xcrun clang must build the benign fixture on macOS");
    assert!(contains_subslice(benign, b"reload_dylib"));
    let findings = scan_macho_appstore_252_markers(benign).unwrap();
    assert!(
        findings.is_empty(),
        "benign clang dylib flagged: {findings:?}"
    );

    let agent = fx
        .hot_rebind_agent_dylib
        .as_ref()
        .expect("xcrun clang must build XCLOOM_HOT_REBIND_C on macOS");
    let findings = scan_macho_appstore_252_markers(agent).unwrap();
    assert!(
        findings
            .iter()
            .any(|f| f.kind == "symtab_hot_symbol" && f.detail.contains("xcloom_last_rebound")),
        "real hot-rebind agent must be flagged, got {findings:?}"
    );
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn appstore_252_distributed_actor_acfuncs_is_not_dynamic_replacement() {
    let fx = tool_built_fixtures();
    let da = fx
        .distributed_actor_dylib
        .as_ref()
        .expect("xcrun swiftc must build the distributed actor fixture on macOS");
    assert!(
        contains_subslice(da, b"__swift5_acfuncs"),
        "fixture lacks __swift5_acfuncs"
    );
    let findings = scan_macho_appstore_252_markers(da).unwrap();
    assert!(
        findings.is_empty(),
        "distributed actor flagged: {findings:?}"
    );

    let dr = fx
        .dynamic_replacement_dylib
        .as_ref()
        .expect("xcrun swiftc must build the dynamic replacement fixture on macOS");
    let findings = scan_macho_appstore_252_markers(dr).unwrap();
    let sect = findings
        .iter()
        .find(|f| f.kind == "swift_dynamic_replacement_section")
        .unwrap_or_else(|| panic!("expected __swift5_replace finding, got {findings:?}"));
    assert!(sect.detail.contains("__swift5_replace"));
    assert!(sect.detail.contains("cannot tell them apart"));
}

proptest! {
    #![proptest_config(fast_proptest_config())]

    #[test]
    fn prop_macho_parsers_never_panic_on_mutated_inputs(
        flips in proptest::collection::vec((any::<usize>(), any::<u8>()), 1..24),
        cut in any::<usize>(),
        use_fat in any::<bool>(),
    ) {
        let thin = build_synthetic_252_macho64(
            0x0100_000c,
            0,
            &[(LC_LOAD_DYLIB, "/usr/lib/libSystem.B.dylib")],
            &[SynthSection { seg: "__TEXT", sect: "__cstring", data: b"XCLoomHotAgent\0" }],
            &[SynthSym { name: "_main", n_type: 0x0f, n_sect: 1 }],
        );
        let mut buf = if use_fat { wrap_fat64(&[(0x0100_000c, 0, &thin)]) } else { thin };
        for (pos, val) in flips {
            let n = buf.len();
            buf[pos % n] = val;
        }
        buf.truncate(cut % (buf.len() + 1));
        let _ = scan_macho_appstore_252_markers(&buf);
        let _ = parse_macho_bytes(&buf);
        let _ = parse_macho_build_versions(&buf);
        let _ = parse_superblob_bytes(&buf);
        let _ = inject_lc_load_dylib(&buf, "@executable_path/Frameworks/libXCLoomHotKernel.dylib");
        let td = tempfile::tempdir().unwrap();
        let p = td.path().join("mutated");
        fs::write(&p, &buf).unwrap();
        let _ = scan_macho_file_appstore_252_markers(&p);
        let _ = extract_macho_superblob_metadata(&p);
        let _ = macho_file_archs(&p);
        let _ = macho_file_build_versions(&p);
    }
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn hot_rebind_constructor_rebinds_tx_slots_and_skips_when_branch_runtime_marker_is_present() {
    use std::process::Command;
    let td = tempfile::tempdir().unwrap();
    let dir = td.path();
    let clang = |args: &[&str]| {
        let out = Command::new("/usr/bin/clang").args(args).output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let mut target_c = String::from("#include <stddef.h>\n");
    for i in 0..64 {
        target_c.push_str(&format!("void *$s4Demo5decoy{i}yyFTX = (void *)0;\n"));
    }
    target_c
        .push_str("void *$s4Demo5helloyyFTX = (void *)0;\nvoid *$s4Demo5worldyyFTX = (void *)0;\n");
    fs::write(dir.join("target.c"), target_c).unwrap();
    fs::write(
        dir.join("patch.c"),
        format!(
            "{XCLOOM_HOT_REBIND_C}\nint $s4Demo5helloyyF(void) {{ return 11; }}\nint $s4Demo5worldyyF(void) {{ return 22; }}\n"
        ),
    )
    .unwrap();
    fs::write(
        dir.join("branch_marker.c"),
        "__attribute__((visibility(\"default\"), used)) int xcloom_branch_runtime_marker(void) { return 1; }\n",
    )
    .unwrap();
    fs::write(
        dir.join("host.c"),
        r#"#include <dlfcn.h>
#include <stdio.h>
#include <stddef.h>
int main(int argc, char **argv) {
    if (argc > 3 && argv[3][0] != '\0') {
        if (!dlopen(argv[3], RTLD_NOW | RTLD_GLOBAL)) { printf("marker:%s\n", dlerror()); return 4; }
    }
    void *t = dlopen(argv[1], RTLD_NOW | RTLD_GLOBAL);
    if (!t) { printf("target:%s\n", dlerror()); return 2; }
    void *p = dlopen(argv[2], RTLD_NOW);
    if (!p) { printf("patch:%s\n", dlerror()); return 3; }
    void **hello = (void **)dlsym(t, "$s4Demo5helloyyFTX");
    void **world = (void **)dlsym(t, "$s4Demo5worldyyFTX");
    void **decoy = (void **)dlsym(t, "$s4Demo5decoy7yyFTX");
    size_t (*count)(void) = (size_t (*)(void))dlsym(p, "xcloom_last_rebound_swift_count");
    int rebound = hello && world && *hello == dlsym(p, "$s4Demo5helloyyF") && *world == dlsym(p, "$s4Demo5worldyyF");
    int untouched = hello && world && *hello == NULL && *world == NULL && (decoy == NULL || *decoy == NULL);
    printf("rebound=%d untouched=%d count=%zu\n", rebound, untouched, count ? count() : 0);
    return 0;
}
"#,
    )
    .unwrap();
    let p = |n: &str| dir.join(n).to_string_lossy().into_owned();
    clang(&[
        "-dynamiclib",
        "-O1",
        &p("target.c"),
        "-o",
        &p("libtarget.dylib"),
    ]);
    clang(&[
        "-dynamiclib",
        "-O1",
        &p("patch.c"),
        "-framework",
        "Foundation",
        "-lobjc",
        "-o",
        &p("patch_1.dylib"),
    ]);
    clang(&[
        "-dynamiclib",
        "-O1",
        &p("branch_marker.c"),
        "-o",
        &p("libbranch_marker.dylib"),
    ]);
    clang(&["-O1", &p("host.c"), "-o", &p("host")]);

    // 1. Without branch runtime marker: rebinds both TX slots.
    let out = Command::new(dir.join("host"))
        .arg(dir.join("libtarget.dylib"))
        .arg(dir.join("patch_1.dylib"))
        .env_remove("XCLOOM_HOT_REBIND_SKIP")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "host failed: {stdout}");
    assert_eq!(stdout.trim(), "rebound=1 untouched=0 count=2");

    // 2. With xcloom_branch_runtime_marker loaded: constructor skips so baseline TX slots stay untouched!
    let out_skip = Command::new(dir.join("host"))
        .arg(dir.join("libtarget.dylib"))
        .arg(dir.join("patch_1.dylib"))
        .arg(dir.join("libbranch_marker.dylib"))
        .env_remove("XCLOOM_HOT_REBIND_SKIP")
        .output()
        .unwrap();
    let stdout_skip = String::from_utf8_lossy(&out_skip.stdout);
    assert!(out_skip.status.success(), "host skip failed: {stdout_skip}");
    assert_eq!(stdout_skip.trim(), "rebound=0 untouched=1 count=0");
}

#[test]
fn appstore_252_detects_all_dev_probe_and_runtime_dylib_load_commands() {
    let cases = [
        (LC_LOAD_DYLIB, "@rpath/libXCLoomFeelProbe.dylib"),
        (
            LC_LOAD_WEAK_DYLIB,
            "@rpath/XCLoomFeelProbe.framework/XCLoomFeelProbe",
        ),
        (LC_LOAD_DYLIB, "@rpath/libXCLoomVirtualPeripherals.dylib"),
        (
            LC_REEXPORT_DYLIB,
            "@rpath/XCLoomVirtualPeripherals.framework/XCLoomVirtualPeripherals",
        ),
        (LC_LAZY_LOAD_DYLIB, "@rpath/libXCLoomReproShim.dylib"),
        (
            LC_LOAD_UPWARD_DYLIB,
            "@rpath/XCLoomReproShim.framework/XCLoomReproShim",
        ),
        (LC_LOAD_DYLIB, "@rpath/libXCLoomBranchRuntime.dylib"),
        (
            LC_LOAD_WEAK_DYLIB,
            "@rpath/XCLoomBranchRuntime.framework/XCLoomBranchRuntime",
        ),
        (LC_LOAD_DYLIB, "@rpath/libXCLoomSqliteTrace.dylib"),
        (
            LC_REEXPORT_DYLIB,
            "@rpath/XCLoomSqliteTrace.framework/XCLoomSqliteTrace",
        ),
    ];
    for (cmd, lib) in cases {
        let bin = build_synthetic_252_macho64(0x0100_000c, 0, &[(cmd, lib)], &[], &[]);
        let findings = scan_macho_appstore_252_markers(&bin).unwrap();
        assert_eq!(
            findings.len(),
            1,
            "expected 1 dylib_load finding for {lib}, got {findings:?}"
        );
        assert_eq!(findings[0].kind, "dylib_load");
        assert!(findings[0].detail.contains(lib));
    }
    assert!(!is_forbidden_252_dylib_name("/usr/lib/libSystem.B.dylib"));
    assert!(!is_forbidden_252_dylib_name("libHotPatchKit.dylib"));
}

#[test]
fn appstore_252_detects_dev_probe_and_runtime_symtab_and_section_markers() {
    let sym_bin = build_synthetic_252_macho64(
        0x0100_000c,
        0,
        &[],
        &[SynthSection {
            seg: "__TEXT",
            sect: "__text",
            data: &[0xc0, 0x03, 0x5f, 0xd6],
        }],
        &[
            SynthSym {
                name: "_xcloom_feel_record_body_eval",
                n_type: 0x0f,
                n_sect: 1,
            },
            SynthSym {
                name: "_xcloom_vp_read_pcm_i16",
                n_type: 0x0f,
                n_sect: 1,
            },
            SynthSym {
                name: "_xcloom_repro_lookup_keychain_shadow",
                n_type: 0x0f,
                n_sect: 1,
            },
            SynthSym {
                name: "_xcloom_branch_switch",
                n_type: 0x0f,
                n_sect: 1,
            },
            SynthSym {
                name: "_xcloom_sqlite_trace_init",
                n_type: 0x0f,
                n_sect: 1,
            },
        ],
    );
    let sym_findings = scan_macho_appstore_252_markers(&sym_bin).unwrap();
    assert_eq!(sym_findings.len(), 5, "got {sym_findings:?}");
    for expected_sym in [
        "_xcloom_feel_record_body_eval",
        "_xcloom_vp_read_pcm_i16",
        "_xcloom_repro_lookup_keychain_shadow",
        "_xcloom_branch_switch",
        "_xcloom_sqlite_trace_init",
    ] {
        assert!(sym_findings
            .iter()
            .any(|f| f.kind == "symtab_hot_symbol" && f.detail.contains(expected_sym)));
    }

    let env_bin = build_synthetic_252_macho64(
        0x0100_000c,
        0,
        &[],
        &[
            SynthSection {
                seg: "__TEXT",
                sect: "__cstring",
                data: b"XCLOOM_FEEL_REPORT_PATH\0XCLOOM_VP_CONFIG_PATH\0XCLOOM_VP_DIR\0",
            },
            SynthSection {
                seg: "__DATA",
                sect: "",
                data: b"XCLOOM_VIRTUAL_EPOCH_MS\0XCLOOM_BRANCH_REVERSIBLE\0",
            },
        ],
        &[],
    );
    let env_findings = scan_macho_appstore_252_markers(&env_bin).unwrap();
    for expected_marker in [
        "XCLOOM_FEEL_REPORT_PATH",
        "XCLOOM_VP_CONFIG_PATH",
        "XCLOOM_VP_DIR",
        "XCLOOM_VIRTUAL_EPOCH_MS",
        "XCLOOM_BRANCH_REVERSIBLE",
    ] {
        let hit = env_findings
            .iter()
            .find(|f| f.kind == "section_marker" && f.detail.contains(expected_marker))
            .unwrap();
        assert!(hit.detail.contains("dev-only XCLoom runtime marker"));
        assert!(!hit.detail.contains("hot-reload agent marker"));
    }
}

#[test]
fn inject_lc_load_dylib_supports_thin64_fat32_fat64_idempotence_headerpad_and_cs_strip() {
    let install_name = "@executable_path/Frameworks/libXCLoomHotKernel.dylib";

    // 1. Insufficient header padding fails explicitly.
    let tight = build_synthetic_252_macho64_with_pad(
        0x0100_000c,
        0,
        &[(LC_LOAD_DYLIB, "/usr/lib/libSystem.B.dylib")],
        &[SynthSection {
            seg: "__TEXT",
            sect: "__text",
            data: &[0xc0, 0x03, 0x5f, 0xd6],
        }],
        &[],
        0,
    );
    let err = inject_lc_load_dylib(&tight, install_name).unwrap_err();
    assert!(
        err.to_string()
            .contains("insufficient Mach-O header padding"),
        "unexpected error: {err:#}"
    );

    // 2. Thin64 with header padding + existing LC_CODE_SIGNATURE strips SuperBlob & injects cleanly.
    let mut padded = build_synthetic_252_macho64_with_pad(
        0x0100_000c,
        0,
        &[(LC_LOAD_DYLIB, "/usr/lib/libSystem.B.dylib")],
        &[
            SynthSection {
                seg: "__TEXT",
                sect: "__text",
                data: &[0xc0, 0x03, 0x5f, 0xd6],
            },
            SynthSection {
                seg: "__LINKEDIT",
                sect: "",
                data: &[0x11; 32],
            },
        ],
        &[],
        128,
    );
    // Append an LC_CODE_SIGNATURE load command + SuperBlob to verify stripping.
    let old_ncmds = u32::from_le_bytes(padded[16..20].try_into().unwrap());
    let old_sizeofcmds = u32::from_le_bytes(padded[20..24].try_into().unwrap()) as usize;
    let sb = build_superblob_with_cd_and_entitlements("TEAM123456", None);
    while !padded.len().is_multiple_of(16) {
        padded.push(0);
    }
    let cs_off = padded.len() as u32;
    padded.extend_from_slice(&sb);
    let cs_cmd_pos = 32 + old_sizeofcmds;
    padded[cs_cmd_pos..cs_cmd_pos + 4].copy_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
    padded[cs_cmd_pos + 4..cs_cmd_pos + 8].copy_from_slice(&16u32.to_le_bytes());
    padded[cs_cmd_pos + 8..cs_cmd_pos + 12].copy_from_slice(&cs_off.to_le_bytes());
    padded[cs_cmd_pos + 12..cs_cmd_pos + 16].copy_from_slice(&(sb.len() as u32).to_le_bytes());
    padded[16..20].copy_from_slice(&(old_ncmds + 1).to_le_bytes());
    padded[20..24].copy_from_slice(&((old_sizeofcmds + 16) as u32).to_le_bytes());

    let td = tempfile::tempdir().unwrap();
    let bin_path = td.path().join("AppBin");
    fs::write(&bin_path, &padded).unwrap();
    assert!(extract_macho_superblob_metadata(&bin_path)
        .unwrap()
        .is_some());

    let injected_first = inject_lc_load_dylib_in_place(&bin_path, install_name).unwrap();
    assert!(injected_first);
    assert!(
        extract_macho_superblob_metadata(&bin_path)
            .unwrap()
            .is_none(),
        "invalidated LC_CODE_SIGNATURE must be stripped"
    );
    let loads = parse_macho_dylib_loads(&bin_path).unwrap();
    assert!(loads.iter().any(|d| d.path == install_name && !d.is_weak));

    // Idempotent second run returns Ok(false) and keeps exact bytes.
    let snap1 = fs::read(&bin_path).unwrap();
    let injected_second = inject_lc_load_dylib_in_place(&bin_path, install_name).unwrap();
    assert!(!injected_second);
    assert_eq!(fs::read(&bin_path).unwrap(), snap1);
    assert_eq!(inject_lc_load_dylib(&snap1, install_name).unwrap(), snap1);

    // 3. Universal FAT32 & FAT64 containers inject across all slices and stay idempotent.
    let slice_x86 = build_synthetic_252_macho64_with_pad(
        0x0100_0007,
        3,
        &[(LC_LOAD_DYLIB, "/usr/lib/libSystem.B.dylib")],
        &[SynthSection {
            seg: "__TEXT",
            sect: "__text",
            data: &[0xc3],
        }],
        &[],
        128,
    );
    let slice_arm = build_synthetic_252_macho64_with_pad(
        0x0100_000c,
        0,
        &[(LC_LOAD_DYLIB, "/usr/lib/libSystem.B.dylib")],
        &[SynthSection {
            seg: "__TEXT",
            sect: "__text",
            data: &[0xc0, 0x03, 0x5f, 0xd6],
        }],
        &[],
        128,
    );
    let fat64 = wrap_fat64(&[(0x0100_000c, 0, &slice_arm), (0x0100_0007, 3, &slice_x86)]);
    let fat_injected = inject_lc_load_dylib(&fat64, install_name).unwrap();
    let fat_loads = parse_macho_dylib_loads_bytes(&fat_injected).unwrap();
    assert!(fat_loads.iter().any(|d| d.path == install_name));
    assert_eq!(
        inject_lc_load_dylib(&fat_injected, install_name).unwrap(),
        fat_injected
    );
}

#[test]
fn inject_lc_load_dylib_reserves_16_bytes_for_lc_code_signature_at_boundary() {
    let install_name = "@executable_path/Frameworks/libXCLoomHotKernel.dylib";
    // 24 (dylib_command) + 52 (install name) + 1 (NUL) = 77 -> aligned up to 8 bytes = 80.
    assert_eq!(install_name.len(), 52);
    let aligned_cmdsize = ((24 + install_name.len() + 1) + 7) & !7;
    assert_eq!(aligned_cmdsize, 80);

    // Helper building a thin arm64 Mach-O with an EXACT number of free zero bytes between
    // `32 + sizeofcmds` and `first_data_off`, optionally containing a 16-byte `LC_CODE_SIGNATURE`.
    let make_exact_pad_bin = |free_pad_after_cmds: usize, with_codesig: bool| -> Vec<u8> {
        let seg_cmd_size = 152usize; // __TEXT + 1 __text section
        let linkedit_cmd_size = 72usize; // __LINKEDIT
        let cs_cmd_size = if with_codesig { 16usize } else { 0usize };
        let sizeofcmds = seg_cmd_size + linkedit_cmd_size + cs_cmd_size;
        let cmds_end = 32 + sizeofcmds;
        let text_off = cmds_end + free_pad_after_cmds;
        let linkedit_off = ((text_off + 16) + 15) & !15;
        let sb = build_superblob_with_cd_and_entitlements("TEAM123456", None);
        let total_len = if with_codesig {
            linkedit_off + sb.len()
        } else {
            linkedit_off + 32
        };

        let mut bin = vec![0u8; total_len];
        let ncmds = if with_codesig { 3u32 } else { 2u32 };
        bin[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        bin[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
        bin[12..16].copy_from_slice(&2u32.to_le_bytes());
        bin[16..20].copy_from_slice(&ncmds.to_le_bytes());
        bin[20..24].copy_from_slice(&(sizeofcmds as u32).to_le_bytes());

        // LC_SEGMENT_64 __TEXT with __text section at `text_off`
        let c0 = 32usize;
        bin[c0..c0 + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
        bin[c0 + 4..c0 + 8].copy_from_slice(&(seg_cmd_size as u32).to_le_bytes());
        bin[c0 + 8..c0 + 14].copy_from_slice(b"__TEXT");
        bin[c0 + 24..c0 + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
        bin[c0 + 32..c0 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
        bin[c0 + 48..c0 + 56].copy_from_slice(&(linkedit_off as u64).to_le_bytes());
        bin[c0 + 56..c0 + 60].copy_from_slice(&5u32.to_le_bytes());
        bin[c0 + 60..c0 + 64].copy_from_slice(&5u32.to_le_bytes());
        bin[c0 + 64..c0 + 68].copy_from_slice(&1u32.to_le_bytes());

        let s0 = c0 + 72;
        bin[s0..s0 + 6].copy_from_slice(b"__text");
        bin[s0 + 16..s0 + 22].copy_from_slice(b"__TEXT");
        bin[s0 + 32..s0 + 40].copy_from_slice(&(0x1_0000_0000u64 + text_off as u64).to_le_bytes());
        bin[s0 + 40..s0 + 48].copy_from_slice(&4u64.to_le_bytes());
        bin[s0 + 48..s0 + 52].copy_from_slice(&(text_off as u32).to_le_bytes());
        bin[s0 + 52..s0 + 56].copy_from_slice(&2u32.to_le_bytes());
        bin[s0 + 64..s0 + 68].copy_from_slice(&0x8000_0400u32.to_le_bytes());
        bin[text_off..text_off + 4].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());

        // LC_SEGMENT_64 __LINKEDIT
        let c1 = c0 + seg_cmd_size;
        bin[c1..c1 + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
        bin[c1 + 4..c1 + 8].copy_from_slice(&(linkedit_cmd_size as u32).to_le_bytes());
        bin[c1 + 8..c1 + 18].copy_from_slice(b"__LINKEDIT");
        bin[c1 + 24..c1 + 32].copy_from_slice(&0x1_0000_4000u64.to_le_bytes());
        bin[c1 + 32..c1 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
        bin[c1 + 40..c1 + 48].copy_from_slice(&(linkedit_off as u64).to_le_bytes());
        bin[c1 + 48..c1 + 56].copy_from_slice(&((total_len - linkedit_off) as u64).to_le_bytes());
        bin[c1 + 56..c1 + 60].copy_from_slice(&1u32.to_le_bytes());
        bin[c1 + 60..c1 + 64].copy_from_slice(&1u32.to_le_bytes());

        if with_codesig {
            let c2 = c1 + linkedit_cmd_size;
            bin[c2..c2 + 4].copy_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
            bin[c2 + 4..c2 + 8].copy_from_slice(&16u32.to_le_bytes());
            bin[c2 + 8..c2 + 12].copy_from_slice(&(linkedit_off as u32).to_le_bytes());
            bin[c2 + 12..c2 + 16].copy_from_slice(&(sb.len() as u32).to_le_bytes());
            bin[linkedit_off..linkedit_off + sb.len()].copy_from_slice(&sb);
        }
        bin
    };

    // Unsigned slice: available_pad in aligned_cmdsize..aligned_cmdsize+16 MUST fail.
    for pad in aligned_cmdsize..(aligned_cmdsize + 16) {
        let bin = make_exact_pad_bin(pad, false);
        let err = inject_lc_load_dylib(&bin, install_name)
            .expect_err(&format!("expected failure for unsigned pad={pad}"));
        let msg = format!("{err:#}");
        assert!(
            msg.contains("insufficient Mach-O header padding") && msg.contains("LC_CODE_SIGNATURE"),
            "unexpected error for pad={pad}: {msg}"
        );
    }

    // Unsigned slice with exact aligned_cmdsize + 16 MUST succeed and leave 16 zero bytes.
    let ok_unsigned = make_exact_pad_bin(aligned_cmdsize + 16, false);
    let injected_unsigned = inject_lc_load_dylib(&ok_unsigned, install_name)
        .expect("exact aligned_cmdsize + 16 must succeed");
    let new_sizeofcmds = u32::from_le_bytes(injected_unsigned[20..24].try_into().unwrap()) as usize;
    let new_cmds_end = 32 + new_sizeofcmds;
    let orig_text_off = 32 + 152 + 72 + aligned_cmdsize + 16;
    assert_eq!(orig_text_off - new_cmds_end, 16);
    assert!(injected_unsigned[new_cmds_end..orig_text_off]
        .iter()
        .all(|&b| b == 0));

    // Signed slice: stripping 16-byte LC_CODE_SIGNATURE frees 16 bytes, so original free pad
    // in (aligned_cmdsize - 16)..aligned_cmdsize gives post-strip available_pad in
    // aligned_cmdsize..aligned_cmdsize+16, which MUST fail because re-signing needs 16 bytes back!
    for orig_pad in (aligned_cmdsize - 16)..aligned_cmdsize {
        let signed_bin = make_exact_pad_bin(orig_pad, true);
        let err = inject_lc_load_dylib(&signed_bin, install_name)
            .expect_err(&format!("expected failure for signed orig_pad={orig_pad}"));
        assert!(
            format!("{err:#}").contains("LC_CODE_SIGNATURE"),
            "unexpected error for signed orig_pad={orig_pad}: {err:#}"
        );
    }

    // Signed slice with original free pad == aligned_cmdsize gives post-strip available_pad == aligned_cmdsize + 16 -> succeeds!
    let ok_signed = make_exact_pad_bin(aligned_cmdsize, true);
    let injected_signed = inject_lc_load_dylib(&ok_signed, install_name)
        .expect("signed slice with post-strip pad == aligned_cmdsize + 16 must succeed");
    let loads = parse_macho_dylib_loads_bytes(&injected_signed).unwrap();
    assert!(loads.iter().any(|d| d.path == install_name));
}

#[test]
fn inspect_macho_headerpad_measures_thin_fat_zerofill_symtab_dysymtab_and_rejects_malformed() {
    // 1. Thin 64-bit Mach-O: subtracts both hdr_size (32) and sizeofcmds (152).
    let seg_cmdsize = 72usize + 80;
    let sect_offset = 2248u32;
    let mut thin64 = vec![0u8; 4096];
    for (i, w) in [MH_MAGIC_64, 0x0100_000c, 0, 2, 1, seg_cmdsize as u32, 0, 0]
        .into_iter()
        .enumerate()
    {
        thin64[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    thin64[32..36].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
    thin64[36..40].copy_from_slice(&(seg_cmdsize as u32).to_le_bytes());
    thin64[40..46].copy_from_slice(b"__TEXT");
    thin64[72..80].copy_from_slice(&0u64.to_le_bytes());
    thin64[80..88].copy_from_slice(&4096u64.to_le_bytes());
    thin64[96..100].copy_from_slice(&1u32.to_le_bytes());
    thin64[104 + 40..104 + 48].copy_from_slice(&16u64.to_le_bytes());
    thin64[104 + 48..104 + 52].copy_from_slice(&sect_offset.to_le_bytes());

    let hp = inspect_macho_headerpad(&thin64).unwrap();
    assert_eq!(
        hp,
        MachoHeaderpadInfo {
            macho_header_bytes: 32,
            ncmds: 1,
            sizeofcmds: 152,
            load_commands_end_offset: 184,
            first_sect_offset: 2248,
            first_data_offset: 2248,
            free_headerpad_bytes: 2248 - 184,
        }
    );

    // 2. Zerofill section (S_ZEROFILL=0x01) is ignored while LC_SYMTAB & LC_DYSYMTAB bound first_data_offset.
    let seg2_cmdsize = 72usize + 2 * 80;
    let symtab_cmdsize = 24usize;
    let dysymtab_cmdsize = 80usize;
    let sizeofcmds = seg2_cmdsize + symtab_cmdsize + dysymtab_cmdsize;
    let mut zf = vec![0u8; 4096];
    for (i, w) in [MH_MAGIC_64, 0x0100_000c, 0, 2, 3, sizeofcmds as u32, 0, 0]
        .into_iter()
        .enumerate()
    {
        zf[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    zf[32..36].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
    zf[36..40].copy_from_slice(&(seg2_cmdsize as u32).to_le_bytes());
    zf[40..46].copy_from_slice(b"__DATA");
    zf[80..88].copy_from_slice(&4096u64.to_le_bytes());
    zf[96..100].copy_from_slice(&2u32.to_le_bytes());
    // Section 0: S_ZEROFILL at low offset 400 (must be skipped).
    let s0 = 32 + 72;
    zf[s0 + 40..s0 + 48].copy_from_slice(&64u64.to_le_bytes());
    zf[s0 + 48..s0 + 52].copy_from_slice(&400u32.to_le_bytes());
    zf[s0 + 64..s0 + 68].copy_from_slice(&0x01u32.to_le_bytes());
    // Section 1: regular section at offset 2048.
    let s1 = s0 + 80;
    zf[s1 + 40..s1 + 48].copy_from_slice(&64u64.to_le_bytes());
    zf[s1 + 48..s1 + 52].copy_from_slice(&2048u32.to_le_bytes());
    // LC_SYMTAB at symoff=1024.
    let sym = 32 + seg2_cmdsize;
    for (i, w) in [LC_SYMTAB, symtab_cmdsize as u32, 1024, 1, 2500, 16]
        .into_iter()
        .enumerate()
    {
        zf[sym + i * 4..sym + i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    // LC_DYSYMTAB with indirectsymoff=900, nindirectsyms=2 (earlier than symoff=1024).
    let dysym = sym + symtab_cmdsize;
    zf[dysym..dysym + 4].copy_from_slice(&LC_DYSYMTAB.to_le_bytes());
    zf[dysym + 4..dysym + 8].copy_from_slice(&(dysymtab_cmdsize as u32).to_le_bytes());
    zf[dysym + 56..dysym + 60].copy_from_slice(&900u32.to_le_bytes());
    zf[dysym + 60..dysym + 64].copy_from_slice(&2u32.to_le_bytes());

    let hp_zf = inspect_macho_headerpad(&zf).unwrap();
    assert_eq!(hp_zf.first_sect_offset, 2048);
    assert_eq!(hp_zf.first_data_offset, 900);
    assert_eq!(hp_zf.free_headerpad_bytes, 900 - (32 + sizeofcmds as u64));

    // 3. Universal FAT32 & FAT64 return the minimum-headroom limiting slice.
    let tight_slice = build_synthetic_252_macho64_with_pad(
        0x0100_000c,
        0,
        &[(LC_LOAD_DYLIB, "/usr/lib/libSystem.B.dylib")],
        &[SynthSection {
            seg: "__TEXT",
            sect: "__text",
            data: &[0xc0, 0x03, 0x5f, 0xd6],
        }],
        &[],
        32,
    );
    let wide_slice = build_synthetic_252_macho64_with_pad(
        0x0100_0007,
        3,
        &[(LC_LOAD_DYLIB, "/usr/lib/libSystem.B.dylib")],
        &[SynthSection {
            seg: "__TEXT",
            sect: "__text",
            data: &[0xc3],
        }],
        &[],
        256,
    );
    let tight_hp = inspect_macho_headerpad(&tight_slice).unwrap();
    let wide_hp = inspect_macho_headerpad(&wide_slice).unwrap();
    assert!(tight_hp.free_headerpad_bytes < wide_hp.free_headerpad_bytes);

    let fat64 = wrap_fat64(&[
        (0x0100_0007, 3, &wide_slice),
        (0x0100_000c, 0, &tight_slice),
    ]);
    assert_eq!(inspect_macho_headerpad(&fat64).unwrap(), tight_hp);

    let off1 = 64usize;
    let off2 = (off1 + wide_slice.len() + 15) & !15;
    let mut fat32 = vec![0u8; off2 + tight_slice.len()];
    fat32[0..4].copy_from_slice(&FAT_MAGIC.to_be_bytes());
    fat32[4..8].copy_from_slice(&2u32.to_be_bytes());
    for (idx, (cpu, sub, o, s)) in [
        (0x0100_0007u32, 3u32, off1, wide_slice.len()),
        (0x0100_000cu32, 0u32, off2, tight_slice.len()),
    ]
    .into_iter()
    .enumerate()
    {
        let p = 8 + idx * 20;
        fat32[p..p + 4].copy_from_slice(&cpu.to_be_bytes());
        fat32[p + 4..p + 8].copy_from_slice(&sub.to_be_bytes());
        fat32[p + 8..p + 12].copy_from_slice(&(o as u32).to_be_bytes());
        fat32[p + 12..p + 16].copy_from_slice(&(s as u32).to_be_bytes());
        fat32[p + 16..p + 20].copy_from_slice(&4u32.to_be_bytes());
    }
    fat32[off1..off1 + wide_slice.len()].copy_from_slice(&wide_slice);
    fat32[off2..off2 + tight_slice.len()].copy_from_slice(&tight_slice);
    assert_eq!(inspect_macho_headerpad(&fat32).unwrap(), tight_hp);

    // 4. Negative cases fail closed: truncated binary, undersized LC_SEGMENT_64, truncated 64/32
    //    section tables, and truncated FAT / FAT64 arch tables.
    assert!(inspect_macho_headerpad(b"\xcf\xfa\xed\xfe\x00\x00").is_err());

    let mut undersized64 = vec![0u8; 512];
    for (i, w) in [MH_MAGIC_64, 0x0100_000c, 0, 2, 1, 40, 0, 0]
        .into_iter()
        .enumerate()
    {
        undersized64[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    undersized64[32..36].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
    undersized64[36..40].copy_from_slice(&40u32.to_le_bytes());
    assert!(inspect_macho_headerpad(&undersized64).is_err());

    let mut trunc_sect64 = thin64.clone();
    trunc_sect64[96..100].copy_from_slice(&2u32.to_le_bytes());
    assert!(inspect_macho_headerpad(&trunc_sect64).is_err());

    let seg32_sz = 56u32 + 68;
    let mut trunc_sect32 = vec![0u8; 512];
    for (i, w) in [MH_MAGIC, 0x0c, 0, 2, 1, seg32_sz, 0]
        .into_iter()
        .enumerate()
    {
        trunc_sect32[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    trunc_sect32[28..32].copy_from_slice(&LC_SEGMENT.to_le_bytes());
    trunc_sect32[32..36].copy_from_slice(&seg32_sz.to_le_bytes());
    trunc_sect32[28 + 48..28 + 52].copy_from_slice(&2u32.to_le_bytes());
    assert!(inspect_macho_headerpad(&trunc_sect32).is_err());

    let mut fat_bad = Vec::new();
    fat_bad.extend_from_slice(&FAT_MAGIC.to_be_bytes());
    fat_bad.extend_from_slice(&4u32.to_be_bytes());
    fat_bad.extend_from_slice(&[0u8; 20]);
    assert!(inspect_macho_headerpad(&fat_bad).is_err());

    let mut fat64_bad = Vec::new();
    fat64_bad.extend_from_slice(&FAT_MAGIC_64.to_be_bytes());
    fat64_bad.extend_from_slice(&2u32.to_be_bytes());
    fat64_bad.extend_from_slice(&[0u8; 32]);
    assert!(inspect_macho_headerpad(&fat64_bad).is_err());
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn inject_lc_load_dylib_real_clang_thin_and_universal_otool_and_codesign_verify() {
    use std::process::Command;

    let td = tempfile::tempdir().unwrap();
    let src = td.path().join("main.c");
    fs::write(&src, "int main(void) { return 0; }\n").unwrap();

    let thin_bin = td.path().join("ThinApp");
    let st = Command::new("/usr/bin/clang")
        .args(["-O2", "-Wl,-headerpad,0x100"])
        .arg(&src)
        .arg("-o")
        .arg(&thin_bin)
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "clang failed: {}",
        String::from_utf8_lossy(&st.stderr)
    );

    let install_name = "@executable_path/Frameworks/libXCLoomHotKernel.dylib";
    assert!(inject_lc_load_dylib_in_place(&thin_bin, install_name).unwrap());
    assert!(!inject_lc_load_dylib_in_place(&thin_bin, install_name).unwrap());

    let otool = Command::new("/usr/bin/otool")
        .arg("-L")
        .arg(&thin_bin)
        .output()
        .unwrap();
    assert!(otool.status.success());
    let otool_out = String::from_utf8_lossy(&otool.stdout);
    assert!(
        otool_out.contains(install_name),
        "otool -L missing injected dylib: {otool_out}"
    );

    // Universal Fat binary (`arm64` + `x86_64`) compiled with real clang!
    let fat_bin = td.path().join("UniversalApp");
    let st_fat = Command::new("/usr/bin/clang")
        .args([
            "-arch",
            "arm64",
            "-arch",
            "x86_64",
            "-O2",
            "-Wl,-headerpad,0x100",
        ])
        .arg(&src)
        .arg("-o")
        .arg(&fat_bin)
        .output()
        .unwrap();
    assert!(
        st_fat.status.success(),
        "universal clang failed: {}",
        String::from_utf8_lossy(&st_fat.stderr)
    );

    assert!(inject_lc_load_dylib_in_place(&fat_bin, install_name).unwrap());
    assert!(!inject_lc_load_dylib_in_place(&fat_bin, install_name).unwrap());

    let otool_fat = Command::new("/usr/bin/otool")
        .args(["-arch", "all", "-L"])
        .arg(&fat_bin)
        .output()
        .unwrap();
    assert!(otool_fat.status.success());
    let otool_fat_str = String::from_utf8_lossy(&otool_fat.stdout);
    assert_eq!(
        otool_fat_str.matches(install_name).count(),
        2,
        "expected install_name in both arm64 and x86_64 slices: {otool_fat_str}"
    );
}

fn build_thin64_uuid_and_dylibs(
    cputype: u32,
    cpusubtype: u32,
    filetype: u32,
    uuid: Option<[u8; 16]>,
    dylib_loads: &[(u32, &str)],
) -> Vec<u8> {
    let mut cmds = Vec::new();
    let mut ncmds: u32 = 0;

    if let Some(u) = uuid {
        cmds.extend_from_slice(&LC_UUID.to_le_bytes());
        cmds.extend_from_slice(&24u32.to_le_bytes());
        cmds.extend_from_slice(&u);
        ncmds += 1;
    }

    for &(cmd, path) in dylib_loads {
        let str_off: u32 = 24;
        let raw_len = 24 + path.len() + 1;
        let cmdsize = (raw_len + 7) & !7;
        cmds.extend_from_slice(&cmd.to_le_bytes());
        cmds.extend_from_slice(&(cmdsize as u32).to_le_bytes());
        cmds.extend_from_slice(&str_off.to_le_bytes());
        cmds.extend_from_slice(&2u32.to_le_bytes()); // timestamp
        cmds.extend_from_slice(&0x0001_0000u32.to_le_bytes()); // current_version
        cmds.extend_from_slice(&0x0001_0000u32.to_le_bytes()); // compatibility_version
        cmds.extend_from_slice(path.as_bytes());
        cmds.push(0);
        while cmds.len() % 8 != 0 {
            cmds.push(0);
        }
        ncmds += 1;
    }

    let mut out = Vec::with_capacity(32 + cmds.len());
    out.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
    out.extend_from_slice(&cputype.to_le_bytes());
    out.extend_from_slice(&cpusubtype.to_le_bytes());
    out.extend_from_slice(&filetype.to_le_bytes());
    out.extend_from_slice(&ncmds.to_le_bytes());
    out.extend_from_slice(&(cmds.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // flags
    out.extend_from_slice(&0u32.to_le_bytes()); // reserved
    out.extend_from_slice(&cmds);
    out
}

fn wrap_fat32_slices(slices: &[(u32, u32, &[u8])]) -> Vec<u8> {
    let table_end = 8 + slices.len() * 20;
    let mut offsets = Vec::with_capacity(slices.len());
    let mut cur = table_end;
    for (_, _, bytes) in slices {
        offsets.push(cur);
        cur += bytes.len();
    }
    let mut fat = Vec::with_capacity(cur);
    fat.extend_from_slice(&FAT_MAGIC.to_be_bytes());
    fat.extend_from_slice(&(slices.len() as u32).to_be_bytes());
    for ((cputype, cpusubtype, bytes), off) in slices.iter().zip(&offsets) {
        fat.extend_from_slice(&cputype.to_be_bytes());
        fat.extend_from_slice(&cpusubtype.to_be_bytes());
        fat.extend_from_slice(&(*off as u32).to_be_bytes());
        fat.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        fat.extend_from_slice(&14u32.to_be_bytes());
    }
    for (_, _, bytes) in slices {
        fat.extend_from_slice(bytes);
    }
    fat
}

fn write_test_info_plist(plist_path: &std::path::Path, entries: &[(&str, &str)]) {
    let mut dict = plist::Dictionary::new();
    for &(k, v) in entries {
        dict.insert(k.to_string(), plist::Value::String(v.to_string()));
    }
    crate::plist_ext::write_plist_with_format(
        plist_path,
        &dict,
        crate::plist_ext::PlistFormat::Xml,
    )
    .unwrap();
}

#[test]
fn classify_app_layout_pure_covers_all_three_layouts_and_rejects_invalid_paths() {
    let load = |path: &str| MachoDylibLoad {
        path: path.to_string(),
        is_weak: false,
    };

    // SingleBinary when no two-layer key and no matching `.debug.dylib` load command.
    assert_eq!(
        classify_app_layout_pure("Demo", None, &[load("@rpath/Other.debug.dylib")]).unwrap(),
        ObservedAppLayout::SingleBinary
    );
    // An executable already named `.debug.dylib` never recurses into `.debug.dylib.debug.dylib`.
    assert_eq!(
        classify_app_layout_pure(
            "Demo.debug.dylib",
            None,
            &[load("@rpath/Demo.debug.dylib.debug.dylib")]
        )
        .unwrap(),
        ObservedAppLayout::SingleBinary
    );

    // XcodeDebugDylib across all 4 supported dyld reference prefixes and both iOS and macOS paths.
    for dylib_ref in [
        "@rpath/Demo.debug.dylib",
        "@executable_path/Demo.debug.dylib",
        "@loader_path/Demo.debug.dylib",
        "Demo.debug.dylib",
    ] {
        assert_eq!(
            classify_app_layout_pure("Demo", None, &[load(dylib_ref)]).unwrap(),
            ObservedAppLayout::XcodeDebugDylib {
                companion_rel_path: "Demo.debug.dylib".to_string(),
            }
        );
        assert_eq!(
            classify_app_layout_pure("Contents/MacOS/Demo", None, &[load(dylib_ref)]).unwrap(),
            ObservedAppLayout::XcodeDebugDylib {
                companion_rel_path: "Contents/MacOS/Demo.debug.dylib".to_string(),
            }
        );
    }

    // XcloomTwoLayer declared via single `XCLoomCodeDylibRelPath` key (trimmed, takes precedence).
    assert_eq!(
        classify_app_layout_pure(
            "Demo",
            Some("  Frameworks/libXCLoomAppCode.dylib  "),
            &[load("@rpath/Demo.debug.dylib")],
        )
        .unwrap(),
        ObservedAppLayout::XcloomTwoLayer {
            code_dylib_rel_path: "Frameworks/libXCLoomAppCode.dylib".to_string(),
        }
    );

    // Invalid bundle-relative paths and self-pointing launch path fail closed with SafetyViolation.
    for bad_rel in [
        "",
        "   ",
        "/etc/passwd",
        "Frameworks/Code.dylib/",
        "../outside.dylib",
        "Frameworks/../outside.dylib",
        "Frameworks/./Code.dylib",
        "./Frameworks/Code.dylib",
        "Frameworks//bad.dylib",
        "Frameworks\\bad.dylib",
        "Frameworks/bad\0.dylib",
        "Demo",
    ] {
        let err = classify_app_layout_pure("Demo", Some(bad_rel), &[]).unwrap_err();
        assert!(
            err.is_safety_violation(),
            "bad rel '{bad_rel}' must be rejected as SafetyViolation, got: {err}"
        );
    }
    let self_mac_err =
        classify_app_layout_pure("Contents/MacOS/Demo", Some("Contents/MacOS/Demo"), &[])
            .unwrap_err();
    assert!(
        self_mac_err.is_safety_violation(),
        "macOS self-pointing code_dylib_rel_path must be rejected as SafetyViolation"
    );

    // Invalid launch_rel_path inputs fail closed with SafetyViolation.
    for bad_launch in [
        "",
        "   ",
        "/Demo",
        "Demo/",
        "../Demo",
        "Contents/./MacOS/Demo",
        "Contents//MacOS/Demo",
        "Contents\\MacOS\\Demo",
        "Demo\0",
    ] {
        let err = classify_app_layout_pure(bad_launch, None, &[]).unwrap_err();
        assert!(
            err.is_safety_violation(),
            "bad launch_rel_path '{bad_launch}' must be rejected as SafetyViolation, got: {err}"
        );
    }
}

#[test]
fn resolve_app_code_uuid_handles_all_three_observed_layouts_and_fat_arm64_preference() {
    let td = tempfile::tempdir().unwrap();

    // 1. SingleBinary (flat iOS bundle) with a stray unreferenced `<Exec>.debug.dylib` -> ignores stray file.
    let single_app = td.path().join("PlainApp.app");
    fs::create_dir_all(&single_app).unwrap();
    write_test_info_plist(
        &single_app.join("Info.plist"),
        &[("CFBundleExecutable", "PlainApp")],
    );
    let plain_bin = build_thin64_uuid_and_dylibs(0x0100_000c, 0, 2, Some([0x11; 16]), &[]);
    let stray_dbg = build_thin64_uuid_and_dylibs(0x0100_000c, 0, 6, Some([0x99; 16]), &[]);
    fs::write(single_app.join("PlainApp"), &plain_bin).unwrap();
    fs::write(single_app.join("PlainApp.debug.dylib"), &stray_dbg).unwrap();

    let single_id = resolve_app_code_uuid(&single_app).unwrap();
    assert_eq!(single_id.layout, ObservedAppLayout::SingleBinary);
    assert_eq!(
        single_id.launch_executable_path,
        single_app.join("PlainApp")
    );
    assert_eq!(single_id.code_image_path, single_app.join("PlainApp"));
    assert_eq!(
        single_id.runtime_injection_target(),
        single_app.join("PlainApp")
    );
    assert_eq!(single_id.code_uuid, "11111111-1111-1111-1111-111111111111");

    // 2. XcodeDebugDylib (`ENABLE_DEBUG_DYLIB=YES`): launch stub stays byte-identical while
    //    `.debug.dylib` UUID changes, and a FAT companion prefers `arm64` over `x86_64`.
    let dbg_app = td.path().join("DebugDylibApp.app");
    fs::create_dir_all(&dbg_app).unwrap();
    write_test_info_plist(
        &dbg_app.join("Info.plist"),
        &[("CFBundleExecutable", "DebugDylibApp")],
    );
    let stub_bin = build_thin64_uuid_and_dylibs(
        0x0100_000c,
        0,
        2,
        Some([0xAA; 16]),
        &[(LC_LOAD_DYLIB, "@rpath/DebugDylibApp.debug.dylib")],
    );
    let dbg_v1 = build_thin64_uuid_and_dylibs(0x0100_000c, 0, 6, Some([0x22; 16]), &[]);
    fs::write(dbg_app.join("DebugDylibApp"), &stub_bin).unwrap();
    fs::write(dbg_app.join("DebugDylibApp.debug.dylib"), &dbg_v1).unwrap();

    let dbg_id_1 = resolve_app_code_uuid(&dbg_app).unwrap();
    assert_eq!(
        dbg_id_1.layout,
        ObservedAppLayout::XcodeDebugDylib {
            companion_rel_path: "DebugDylibApp.debug.dylib".to_string(),
        }
    );
    assert_eq!(
        dbg_id_1.launch_executable_path,
        dbg_app.join("DebugDylibApp")
    );
    assert_eq!(
        dbg_id_1.code_image_path,
        dbg_app.join("DebugDylibApp.debug.dylib")
    );
    assert_eq!(
        dbg_id_1.runtime_injection_target(),
        dbg_app.join("DebugDylibApp.debug.dylib")
    );
    assert_eq!(dbg_id_1.code_uuid, "22222222-2222-2222-2222-222222222222");

    // Edit Swift code -> stub stays byte-identical (UUID AAAA...), FAT companion carries x86_64 + arm64.
    let x86_slice = build_thin64_uuid_and_dylibs(0x0100_0007, 3, 6, Some([0x33; 16]), &[]);
    let arm64_slice = build_thin64_uuid_and_dylibs(0x0100_000c, 0, 6, Some([0x44; 16]), &[]);
    let dbg_v2_fat =
        wrap_fat32_slices(&[(0x0100_0007, 3, &x86_slice), (0x0100_000c, 0, &arm64_slice)]);
    fs::write(dbg_app.join("DebugDylibApp.debug.dylib"), &dbg_v2_fat).unwrap();

    let dbg_id_2 = resolve_app_code_uuid(&dbg_app).unwrap();
    assert_eq!(dbg_id_2.code_uuid, "44444444-4444-4444-4444-444444444444");
    assert_ne!(dbg_id_2.code_uuid, dbg_id_1.code_uuid);

    // Standalone executable resolver agrees on `<Exec>.debug.dylib`.
    let exec_id = resolve_executable_code_uuid(&dbg_app.join("DebugDylibApp")).unwrap();
    assert_eq!(exec_id.code_uuid, dbg_id_2.code_uuid);
    assert_eq!(exec_id.code_image_path, dbg_id_2.code_image_path);

    // 3. macOS Contents/MacOS bundle with XcodeDebugDylib.
    let mac_app = td.path().join("MacDemo.app");
    fs::create_dir_all(mac_app.join("Contents/MacOS")).unwrap();
    write_test_info_plist(
        &mac_app.join("Contents/Info.plist"),
        &[("CFBundleExecutable", "MacDemo")],
    );
    let mac_stub = build_thin64_uuid_and_dylibs(
        0x0100_000c,
        0,
        2,
        Some([0xAB; 16]),
        &[(LC_LOAD_DYLIB, "@executable_path/MacDemo.debug.dylib")],
    );
    let mac_dbg = build_thin64_uuid_and_dylibs(0x0100_000c, 0, 6, Some([0x55; 16]), &[]);
    fs::write(mac_app.join("Contents/MacOS/MacDemo"), &mac_stub).unwrap();
    fs::write(mac_app.join("Contents/MacOS/MacDemo.debug.dylib"), &mac_dbg).unwrap();

    let mac_id = resolve_app_code_uuid(&mac_app).unwrap();
    assert_eq!(
        mac_id.layout,
        ObservedAppLayout::XcodeDebugDylib {
            companion_rel_path: "Contents/MacOS/MacDemo.debug.dylib".to_string(),
        }
    );
    assert_eq!(mac_id.code_uuid, "55555555-5555-5555-5555-555555555555");

    // 4. XcloomTwoLayer declared with single `XCLoomCodeDylibRelPath` key under Frameworks/.
    let two_app = td.path().join("TwoLayer.app");
    fs::create_dir_all(two_app.join("Frameworks")).unwrap();
    write_test_info_plist(
        &two_app.join("Info.plist"),
        &[
            ("CFBundleExecutable", "TwoLayer"),
            (
                XCLOOM_CODE_DYLIB_REL_PATH_PLIST_KEY,
                "Frameworks/libXCLoomAppCode.dylib",
            ),
        ],
    );
    let two_stub = build_thin64_uuid_and_dylibs(0x0100_000c, 0, 2, Some([0xBB; 16]), &[]);
    let two_code = build_thin64_uuid_and_dylibs(0x0100_000c, 0, 6, Some([0x66; 16]), &[]);
    fs::write(two_app.join("TwoLayer"), &two_stub).unwrap();
    fs::write(two_app.join("Frameworks/libXCLoomAppCode.dylib"), &two_code).unwrap();

    let two_id = resolve_app_code_uuid(&two_app).unwrap();
    assert_eq!(
        two_id.layout,
        ObservedAppLayout::XcloomTwoLayer {
            code_dylib_rel_path: "Frameworks/libXCLoomAppCode.dylib".to_string(),
        }
    );
    assert_eq!(two_id.launch_executable_path, two_app.join("TwoLayer"));
    assert_eq!(
        two_id.code_image_path,
        two_app.join("Frameworks/libXCLoomAppCode.dylib")
    );
    // Two-layer injects runtime dylibs into the thin launch stub so Gen-N code swaps keep them loaded.
    assert_eq!(two_id.runtime_injection_target(), two_app.join("TwoLayer"));
    assert_eq!(two_id.code_uuid, "66666666-6666-6666-6666-666666666666");
}

#[test]
fn resolve_app_code_uuid_fails_closed_on_missing_symlinked_or_escaping_code_images() {
    let td = tempfile::tempdir().unwrap();
    let outside = td.path().join("outside.dylib");
    let valid_dylib = build_thin64_uuid_and_dylibs(0x0100_000c, 0, 6, Some([0x77; 16]), &[]);
    fs::write(&outside, &valid_dylib).unwrap();

    // 1. Linked `<Exec>.debug.dylib` missing -> MissingDebugDylibCompanion (never falls back to stub!).
    let missing_dbg = td.path().join("MissingDbg.app");
    fs::create_dir_all(&missing_dbg).unwrap();
    write_test_info_plist(
        &missing_dbg.join("Info.plist"),
        &[("CFBundleExecutable", "MissingDbg")],
    );
    let stub = build_thin64_uuid_and_dylibs(
        0x0100_000c,
        0,
        2,
        Some([0xAA; 16]),
        &[(LC_LOAD_DYLIB, "@rpath/MissingDbg.debug.dylib")],
    );
    fs::write(missing_dbg.join("MissingDbg"), &stub).unwrap();
    let err = resolve_app_code_uuid(&missing_dbg).unwrap_err();
    assert!(
        matches!(
            err.downcast_ref::<CodeIdentityError>(),
            Some(CodeIdentityError::MissingDebugDylibCompanion(_))
        ),
        "expected MissingDebugDylibCompanion, got: {err:#}"
    );
    let exec_err = resolve_executable_code_uuid(&missing_dbg.join("MissingDbg")).unwrap_err();
    assert!(
        matches!(
            exec_err.downcast_ref::<CodeIdentityError>(),
            Some(CodeIdentityError::MissingDebugDylibCompanion(_))
        ),
        "expected MissingDebugDylibCompanion from executable resolver, got: {exec_err:#}"
    );

    // 2. Directory at `<Exec>.debug.dylib` -> SafetyViolation (non-regular companion).
    fs::create_dir_all(missing_dbg.join("MissingDbg.debug.dylib")).unwrap();
    let dir_err = resolve_app_code_uuid(&missing_dbg).unwrap_err();
    assert!(
        matches!(
            dir_err.downcast_ref::<CodeIdentityError>(),
            Some(CodeIdentityError::SafetyViolation { detail, .. }) if detail.contains("non-regular debug dylib companion")
        ),
        "expected SafetyViolation(non-regular debug dylib companion), got: {dir_err:#}"
    );
    fs::remove_dir_all(missing_dbg.join("MissingDbg.debug.dylib")).unwrap();

    // 3. Symlinked companion / main executable / two-layer escape.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, missing_dbg.join("MissingDbg.debug.dylib")).unwrap();
        let sym_err = resolve_app_code_uuid(&missing_dbg).unwrap_err();
        assert!(
            matches!(
                sym_err.downcast_ref::<CodeIdentityError>(),
                Some(CodeIdentityError::SafetyViolation { detail, .. }) if detail.contains("symlinked debug dylib companion")
            ),
            "expected SafetyViolation(symlinked debug dylib companion), got: {sym_err:#}"
        );

        let sym_exe_app = td.path().join("SymExe.app");
        fs::create_dir_all(&sym_exe_app).unwrap();
        write_test_info_plist(
            &sym_exe_app.join("Info.plist"),
            &[("CFBundleExecutable", "SymExe")],
        );
        std::os::unix::fs::symlink(&outside, sym_exe_app.join("SymExe")).unwrap();
        let exe_err = resolve_app_code_uuid(&sym_exe_app).unwrap_err();
        assert!(
            matches!(
                exe_err.downcast_ref::<CodeIdentityError>(),
                Some(CodeIdentityError::SafetyViolation { detail, .. }) if detail.contains("symlinked main executable")
            ),
            "expected SafetyViolation(symlinked main executable), got: {exe_err:#}"
        );

        let two_sym = td.path().join("TwoSym.app");
        fs::create_dir_all(two_sym.join("Frameworks")).unwrap();
        write_test_info_plist(
            &two_sym.join("Info.plist"),
            &[
                ("CFBundleExecutable", "TwoSym"),
                (
                    XCLOOM_CODE_DYLIB_REL_PATH_PLIST_KEY,
                    "Frameworks/libXCLoomAppCode.dylib",
                ),
            ],
        );
        fs::write(two_sym.join("TwoSym"), &valid_dylib).unwrap();
        std::os::unix::fs::symlink(&outside, two_sym.join("Frameworks/libXCLoomAppCode.dylib"))
            .unwrap();
        let two_sym_err = resolve_app_code_uuid(&two_sym).unwrap_err();
        assert!(
            matches!(
                two_sym_err.downcast_ref::<CodeIdentityError>(),
                Some(CodeIdentityError::SafetyViolation { detail, .. }) if detail.contains("symlinked two-layer code dylib")
            ),
            "expected SafetyViolation(symlinked two-layer code dylib), got: {two_sym_err:#}"
        );
    }

    // 4. Two-layer invalid paths (`..` traversal, absolute path, empty, missing file).
    let two_bad = td.path().join("TwoBad.app");
    fs::create_dir_all(&two_bad).unwrap();
    fs::write(two_bad.join("TwoBad"), &valid_dylib).unwrap();

    for bad_rel in [
        "../outside.dylib",
        "/etc/passwd",
        "Frameworks//bad.dylib",
        "",
    ] {
        write_test_info_plist(
            &two_bad.join("Info.plist"),
            &[
                ("CFBundleExecutable", "TwoBad"),
                (XCLOOM_CODE_DYLIB_REL_PATH_PLIST_KEY, bad_rel),
            ],
        );
        let err = resolve_app_code_uuid(&two_bad).unwrap_err();
        assert!(
            matches!(
                err.downcast_ref::<CodeIdentityError>(),
                Some(e) if e.is_safety_violation()
            ),
            "bad rel '{bad_rel}' must fail with SafetyViolation, got: {err:#}"
        );
    }

    write_test_info_plist(
        &two_bad.join("Info.plist"),
        &[
            ("CFBundleExecutable", "TwoBad"),
            (
                XCLOOM_CODE_DYLIB_REL_PATH_PLIST_KEY,
                "Frameworks/missing.dylib",
            ),
        ],
    );
    let miss_err = resolve_app_code_uuid(&two_bad).unwrap_err();
    assert!(
        matches!(
            miss_err.downcast_ref::<CodeIdentityError>(),
            Some(CodeIdentityError::MissingCodeDylib(_))
        ),
        "expected MissingCodeDylib, got: {miss_err:#}"
    );

    // 5. Missing LC_UUID in code image -> MissingMachoUuid.
    let no_uuid = td.path().join("NoUuid.app");
    fs::create_dir_all(&no_uuid).unwrap();
    write_test_info_plist(
        &no_uuid.join("Info.plist"),
        &[("CFBundleExecutable", "NoUuid")],
    );
    let no_uuid_bin = build_thin64_uuid_and_dylibs(0x0100_000c, 0, 2, None, &[]);
    fs::write(no_uuid.join("NoUuid"), &no_uuid_bin).unwrap();
    let uuid_err = resolve_app_code_uuid(&no_uuid).unwrap_err();
    assert!(
        matches!(
            uuid_err.downcast_ref::<CodeIdentityError>(),
            Some(CodeIdentityError::MissingMachoUuid(_))
        ),
        "expected MissingMachoUuid, got: {uuid_err:#}"
    );
}

#[test]
fn resolve_app_code_uuid_r2_layout_validation_and_lazy_dylib_detection() {
    let td = tempfile::tempdir().unwrap();
    let valid_exec = build_thin64_uuid_and_dylibs(0x0100_000c, 0, 2, Some([0x12; 16]), &[]);
    let valid_dylib = build_thin64_uuid_and_dylibs(0x0100_000c, 0, 6, Some([0x34; 16]), &[]);

    // 1. Interior `.` segment and `code_dylib_rel_path == launch_rel` must fail closed.
    let two_bad = td.path().join("TwoBadR2.app");
    fs::create_dir_all(two_bad.join("Frameworks")).unwrap();
    fs::write(two_bad.join("TwoBadR2"), &valid_exec).unwrap();
    fs::write(two_bad.join("Frameworks/Code.dylib"), &valid_dylib).unwrap();

    for bad_rel in [
        "Frameworks/./Code.dylib",
        "./Frameworks/Code.dylib",
        "TwoBadR2",
    ] {
        write_test_info_plist(
            &two_bad.join("Info.plist"),
            &[
                ("CFBundleExecutable", "TwoBadR2"),
                (XCLOOM_CODE_DYLIB_REL_PATH_PLIST_KEY, bad_rel),
            ],
        );
        let err = resolve_app_code_uuid(&two_bad).unwrap_err();
        assert!(
            matches!(
                err.downcast_ref::<CodeIdentityError>(),
                Some(e) if e.is_safety_violation()
            ),
            "bad rel '{bad_rel}' must fail with SafetyViolation, got: {err:#}"
        );
    }

    // 2. Corrupt non-Mach-O launch stub fails closed under BOTH XcloomTwoLayer and SingleBinary.
    let corrupt_two = td.path().join("CorruptTwo.app");
    fs::create_dir_all(corrupt_two.join("Frameworks")).unwrap();
    fs::write(corrupt_two.join("CorruptTwo"), b"not-a-macho-stub").unwrap();
    fs::write(corrupt_two.join("Frameworks/Code.dylib"), &valid_dylib).unwrap();
    write_test_info_plist(
        &corrupt_two.join("Info.plist"),
        &[
            ("CFBundleExecutable", "CorruptTwo"),
            (
                XCLOOM_CODE_DYLIB_REL_PATH_PLIST_KEY,
                "Frameworks/Code.dylib",
            ),
        ],
    );
    assert!(
        observe_app_layout(&corrupt_two).is_err(),
        "corrupt non-Mach-O launch stub must fail closed under XcloomTwoLayer"
    );

    let corrupt_single = td.path().join("CorruptSingle.app");
    fs::create_dir_all(&corrupt_single).unwrap();
    fs::write(corrupt_single.join("CorruptSingle"), b"not-a-macho").unwrap();
    write_test_info_plist(
        &corrupt_single.join("Info.plist"),
        &[("CFBundleExecutable", "CorruptSingle")],
    );
    assert!(
        observe_app_layout(&corrupt_single).is_err(),
        "corrupt non-Mach-O launch stub must fail closed under SingleBinary"
    );

    // 3. Non-regular directory at `app_dir/Info.plist` fails closed even if `Contents/Info.plist` exists.
    let dir_plist_app = td.path().join("DirPlist.app");
    fs::create_dir_all(dir_plist_app.join("Info.plist")).unwrap();
    fs::create_dir_all(dir_plist_app.join("Contents/MacOS")).unwrap();
    fs::write(dir_plist_app.join("Contents/MacOS/DirPlist"), &valid_exec).unwrap();
    write_test_info_plist(
        &dir_plist_app.join("Contents/Info.plist"),
        &[("CFBundleExecutable", "DirPlist")],
    );
    let plist_err = observe_app_layout(&dir_plist_app).unwrap_err();
    assert!(
        matches!(
            plist_err.downcast_ref::<CodeIdentityError>(),
            Some(CodeIdentityError::SafetyViolation { detail, .. }) if detail.contains("non-regular Info.plist")
        ),
        "expected SafetyViolation(non-regular Info.plist), got: {plist_err:#}"
    );

    // 4. LC_LAZY_LOAD_DYLIB (0x20) referencing `<Exec>.debug.dylib` is recognized as XcodeDebugDylib
    //    across both `resolve_app_code_uuid` and `resolve_executable_code_uuid`.
    let lazy_app = td.path().join("LazyDbg.app");
    fs::create_dir_all(&lazy_app).unwrap();
    let lazy_stub = build_thin64_uuid_and_dylibs(
        0x0100_000c,
        0,
        2,
        Some([0xAB; 16]),
        &[(LC_LAZY_LOAD_DYLIB, "@rpath/LazyDbg.debug.dylib")],
    );
    fs::write(lazy_app.join("LazyDbg"), &lazy_stub).unwrap();
    fs::write(lazy_app.join("LazyDbg.debug.dylib"), &valid_dylib).unwrap();
    write_test_info_plist(
        &lazy_app.join("Info.plist"),
        &[("CFBundleExecutable", "LazyDbg")],
    );
    let app_id = resolve_app_code_uuid(&lazy_app).unwrap();
    let exec_id = resolve_executable_code_uuid(&lazy_app.join("LazyDbg")).unwrap();
    assert_eq!(
        app_id.layout,
        ObservedAppLayout::XcodeDebugDylib {
            companion_rel_path: "LazyDbg.debug.dylib".to_string(),
        }
    );
    assert_eq!(app_id.code_uuid, "34343434-3434-3434-3434-343434343434");
    assert_eq!(exec_id.code_uuid, app_id.code_uuid);
}

#[test]
fn injection_headroom_matches_inject_lc_load_dylib_across_signed_unsigned_batch_idempotent_and_fat()
{
    let kernel = "@executable_path/Frameworks/libXCLoomHotKernel.dylib";
    let overlay = "@executable_path/Frameworks/libXCLoomDevOverlay.dylib";

    assert_eq!(lc_load_dylib_cmdsize(kernel, true).unwrap(), 80);
    assert_eq!(lc_load_dylib_cmdsize(overlay, true).unwrap(), 80);
    assert_eq!(lc_load_dylib_cmdsize(kernel, false).unwrap(), 80);
    assert!(lc_load_dylib_cmdsize("", true).is_err());
    assert!(lc_load_dylib_cmdsize("foo\0bar", true).is_err());

    let make_bin = |raw_pad: usize, with_codesig: bool, preloaded: &[&str]| -> Vec<u8> {
        let mut dylib_cmds = Vec::new();
        for &path in preloaded {
            let sz = lc_load_dylib_cmdsize(path, true).unwrap();
            let mut cmd = vec![0u8; sz];
            cmd[0..4].copy_from_slice(&LC_LOAD_DYLIB.to_le_bytes());
            cmd[4..8].copy_from_slice(&(sz as u32).to_le_bytes());
            cmd[8..12].copy_from_slice(&24u32.to_le_bytes());
            cmd[24..24 + path.len()].copy_from_slice(path.as_bytes());
            dylib_cmds.push(cmd);
        }
        let dylib_bytes: usize = dylib_cmds.iter().map(Vec::len).sum();
        let seg_cmd_size = 72usize + 80;
        let linkedit_cmd_size = 72usize;
        let codesig_cmd_size = if with_codesig { 16usize } else { 0usize };
        let ncmds = 2u32 + dylib_cmds.len() as u32 + u32::from(with_codesig);
        let sizeofcmds = seg_cmd_size + linkedit_cmd_size + dylib_bytes + codesig_cmd_size;
        let cmds_end = 32 + sizeofcmds;
        let text_off = cmds_end + raw_pad;
        let linkedit_off = (text_off + 64 + 0xfff) & !0xfff;
        let sb = if with_codesig {
            build_superblob_with_cd_and_entitlements("TEAM123456", None)
        } else {
            Vec::new()
        };
        let total_len = linkedit_off + sb.len().max(64);

        let mut bin = vec![0u8; total_len];
        for (i, w) in [
            MH_MAGIC_64,
            0x0100_000c,
            0,
            2,
            ncmds,
            sizeofcmds as u32,
            0,
            0,
        ]
        .into_iter()
        .enumerate()
        {
            bin[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }

        let c0 = 32usize;
        bin[c0..c0 + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
        bin[c0 + 4..c0 + 8].copy_from_slice(&(seg_cmd_size as u32).to_le_bytes());
        bin[c0 + 8..c0 + 14].copy_from_slice(b"__TEXT");
        bin[c0 + 32..c0 + 40].copy_from_slice(&(linkedit_off as u64).to_le_bytes());
        bin[c0 + 48..c0 + 56].copy_from_slice(&(linkedit_off as u64).to_le_bytes());
        bin[c0 + 64..c0 + 68].copy_from_slice(&1u32.to_le_bytes());
        let s0 = c0 + 72;
        bin[s0..s0 + 6].copy_from_slice(b"__text");
        bin[s0 + 16..s0 + 22].copy_from_slice(b"__TEXT");
        bin[s0 + 40..s0 + 48].copy_from_slice(&4u64.to_le_bytes());
        bin[s0 + 48..s0 + 52].copy_from_slice(&(text_off as u32).to_le_bytes());
        bin[text_off..text_off + 4].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());

        let c1 = c0 + seg_cmd_size;
        bin[c1..c1 + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
        bin[c1 + 4..c1 + 8].copy_from_slice(&(linkedit_cmd_size as u32).to_le_bytes());
        bin[c1 + 8..c1 + 18].copy_from_slice(b"__LINKEDIT");
        bin[c1 + 32..c1 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
        bin[c1 + 40..c1 + 48].copy_from_slice(&(linkedit_off as u64).to_le_bytes());
        bin[c1 + 48..c1 + 56].copy_from_slice(&((total_len - linkedit_off) as u64).to_le_bytes());

        let mut cur = c1 + linkedit_cmd_size;
        for cmd in dylib_cmds {
            bin[cur..cur + cmd.len()].copy_from_slice(&cmd);
            cur += cmd.len();
        }
        if with_codesig {
            bin[cur..cur + 4].copy_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
            bin[cur + 4..cur + 8].copy_from_slice(&16u32.to_le_bytes());
            bin[cur + 8..cur + 12].copy_from_slice(&(linkedit_off as u32).to_le_bytes());
            bin[cur + 12..cur + 16].copy_from_slice(&(sb.len() as u32).to_le_bytes());
            bin[linkedit_off..linkedit_off + sb.len()].copy_from_slice(&sb);
        }
        bin
    };

    let td = tempfile::tempdir().unwrap();
    let inspect_bytes = |name: &str, bytes: &[u8]| -> InjectionHeadroom {
        let p = td.path().join(name);
        fs::write(&p, bytes).unwrap();
        inspect_macho_file_injection_headroom(&p).unwrap()
    };

    // 1. Exact signed vs unsigned boundary matches `inject_lc_load_dylib`.
    let unsigned_80 = make_bin(80, false, &[]);
    let hr_u80 = inspect_bytes("u80", &unsigned_80);
    assert_eq!(hr_u80.usable_bytes(), 64);
    assert!(!hr_u80.check_install_names(&[kernel]).unwrap().fits);
    assert!(inject_lc_load_dylib(&unsigned_80, kernel).is_err());

    let signed_80 = make_bin(80, true, &[]);
    let hr_s80 = inspect_bytes("s80", &signed_80);
    assert_eq!(hr_s80.usable_bytes(), 80);
    assert_eq!(hr_s80.post_strip_available_bytes(), 96);
    assert!(hr_s80.check_install_names(&[kernel]).unwrap().fits);
    assert!(inject_lc_load_dylib(&signed_80, kernel).is_ok());

    // 2. Multi-dylib batch (kernel + overlay = 160 B usable, 176 B post-strip).
    let signed_159 = make_bin(159, true, &[]);
    let hr_159 = inspect_bytes("s159", &signed_159);
    let chk_159 = hr_159.check_install_names(&[kernel, overlay]).unwrap();
    assert!(!chk_159.fits);
    assert_eq!(chk_159.available_bytes, 159);
    assert_eq!(chk_159.required_bytes, 160);
    assert_eq!(chk_159.reserve_bytes, LC_CODE_SIGNATURE_CMD_RESERVE as u64);
    assert!(chk_159.nonzero_pad_offset.is_none());
    assert!(hr_159.check_install_names(&[kernel]).unwrap().fits);

    let signed_160 = make_bin(160, true, &[]);
    let hr_160 = inspect_bytes("s160", &signed_160);
    let chk_160 = hr_160.check_install_names(&[kernel, overlay]).unwrap();
    assert!(chk_160.fits);
    assert!(chk_160.nonzero_pad_offset.is_none());
    let step1 = inject_lc_load_dylib(&signed_160, kernel).unwrap();
    let step2 = inject_lc_load_dylib(&step1, overlay).unwrap();
    let hr_after = inspect_bytes("s160_after", &step2);
    assert_eq!(hr_after.usable_bytes(), 0);
    // Idempotent re-check on 0-byte-remaining already-injected binary MUST pass.
    let chk_idem = hr_after.check_install_names(&[kernel, overlay]).unwrap();
    assert!(chk_idem.fits);
    assert_eq!(chk_idem.required_bytes, 0);
    assert_eq!(chk_idem.reserve_bytes, 0);

    // 3. Non-zero headerpad slack parity with Stage 3 `inject_lc_load_dylib` (including
    //    size-shortfall precedence over non-zero slack).
    let mut dirty_in_range = make_bin(256, true, &[]);
    let dirty_hdr = inspect_macho_headerpad(&dirty_in_range).unwrap();
    let nz_in = dirty_hdr.load_commands_end_offset as usize + 8;
    dirty_in_range[nz_in] = 0xaa;
    let dirty_file_hr = inspect_bytes("DirtyPadApp", &dirty_in_range);
    let dirty_chk = dirty_file_hr.check_install_names(&[kernel]).unwrap();
    assert!(!dirty_chk.fits);
    assert_eq!(dirty_chk.nonzero_pad_offset, Some(nz_in as u64));
    assert!(inject_lc_load_dylib(&dirty_in_range, kernel).is_err());

    // When headerpad is ALSO too small, insufficient-bytes takes precedence (nonzero_pad_offset = None).
    let mut dirty_tight = make_bin(32, true, &[]);
    let tight_hdr = inspect_macho_headerpad(&dirty_tight).unwrap();
    dirty_tight[tight_hdr.load_commands_end_offset as usize + 4] = 0xcc;
    let dirty_tight_chk = inspect_bytes("DirtyTightApp", &dirty_tight)
        .check_install_names(&[kernel])
        .unwrap();
    assert!(!dirty_tight_chk.fits);
    assert!(dirty_tight_chk.nonzero_pad_offset.is_none());

    let mut dirty_beyond = make_bin(256, true, &[]);
    let nz_far = dirty_hdr.load_commands_end_offset as usize + 200;
    dirty_beyond[nz_far] = 0xbb;
    let far_hr = inspect_bytes("DirtyBeyondApp", &dirty_beyond);
    assert!(far_hr.check_install_names(&[kernel]).unwrap().fits);
    assert!(inject_lc_load_dylib(&dirty_beyond, kernel).is_ok());

    // 4. Universal FAT64 limiting slice + symlink rejection.
    let tight = make_bin(32, true, &[]);
    let wide = make_bin(512, true, &[]);
    let fat64 = wrap_fat64(&[(0x0100_0007, 3, &wide), (0x0100_000c, 0, &tight)]);
    let fat_path = td.path().join("FatApp");
    fs::write(&fat_path, &fat64).unwrap();
    let file_hr = inspect_macho_file_injection_headroom(&fat_path).unwrap();
    assert_eq!(file_hr.usable_bytes(), 32);
    assert!(!file_hr.check_install_names(&[kernel]).unwrap().fits);

    #[cfg(unix)]
    {
        let link_path = td.path().join("LinkApp");
        std::os::unix::fs::symlink(&fat_path, &link_path).unwrap();
        assert!(inspect_macho_file_injection_headroom(&link_path).is_err());
    }
}

#[test]
fn inspect_macho_file_runtime_compat_handles_symtab_stripped_objc_dysymtab_and_truncation() {
    let td = tempfile::tempdir().unwrap();

    // 1. Standard Mach-O with linked dylibs + exact & substring LC_SYMTAB symbols.
    let bin = build_synthetic_252_macho64_with_pad(
        0x0100_000c,
        0,
        &[
            (LC_LOAD_DYLIB, "/usr/lib/libSystem.B.dylib"),
            (LC_LOAD_DYLIB, "@rpath/Sentry.framework/Sentry"),
        ],
        &[SynthSection {
            seg: "__TEXT",
            sect: "__text",
            data: &[0xc0, 0x03, 0x5f, 0xd6],
        }],
        &[
            SynthSym {
                name: "_ptrace",
                n_type: 0x01,
                n_sect: 0,
            },
            SynthSym {
                name: "_my_ptrace_helper",
                n_type: 0x0f,
                n_sect: 1,
            },
            SynthSym {
                name: "_OBJC_CLASS_$_FIRCrashlytics",
                n_type: 0x0f,
                n_sect: 1,
            },
            SynthSym {
                name: "_$s16IOSSecuritySuiteAAC13amIJailbrokenSbyFZ",
                n_type: 0x0f,
                n_sect: 1,
            },
        ],
        128,
    );
    let bin_path = td.path().join("CommercialApp");
    fs::write(&bin_path, &bin).unwrap();

    let summary = inspect_macho_file_runtime_compat(
        &bin_path,
        &["_ptrace", "_not_present"],
        &["FIRCrashlytics", "IOSSecuritySuite", "Appdome"],
        &["Bugly"],
    )
    .unwrap();
    assert!(!summary.truncated);
    assert_eq!(summary.scanned_symbols, 4);
    assert_eq!(summary.scanned_objc_classes, 0);
    assert!(summary
        .dylib_loads
        .iter()
        .any(|d| d == "@rpath/Sentry.framework/Sentry"));
    assert_eq!(
        summary.matched_symbol_needles,
        vec!["FIRCrashlytics", "IOSSecuritySuite", "_ptrace"]
    );

    // 2. Stripped Release binary (zero LC_SYMTAB entries) with `__TEXT,__objc_classname`.
    let stripped = build_synthetic_252_macho64_with_pad(
        0x0100_000c,
        0,
        &[(LC_LOAD_DYLIB, "/usr/lib/libSystem.B.dylib")],
        &[
            SynthSection {
                seg: "__TEXT",
                sect: "__text",
                data: &[0xc0, 0x03, 0x5f, 0xd6],
            },
            SynthSection {
                seg: "__TEXT",
                sect: "__objc_classname",
                data: b"FIRCrashlytics\0SentrySDK\0Bugly\0_TtC16IOSSecuritySuite16IOSSecuritySuite\0MyCleanClass\0",
            },
        ],
        &[],
        128,
    );
    let stripped_path = td.path().join("StrippedReleaseApp");
    fs::write(&stripped_path, &stripped).unwrap();
    let stripped_summary = inspect_macho_file_runtime_compat(
        &stripped_path,
        &["_ptrace"],
        &["FIRCrashlytics", "SentrySDK", "IOSSecuritySuite"],
        &["Bugly"],
    )
    .unwrap();
    assert!(!stripped_summary.truncated);
    assert_eq!(stripped_summary.scanned_symbols, 0);
    assert_eq!(stripped_summary.scanned_objc_classes, 5);
    assert_eq!(
        stripped_summary.matched_symbol_needles,
        vec!["Bugly", "FIRCrashlytics", "IOSSecuritySuite", "SentrySDK"]
    );

    // 3. Monolithic Debug binary with >500k N_STAB local symbols + LC_DYSYMTAB external/undef
    //    ranges: streams only external + undefined symbols without tripping truncation.
    let n_stab = 500_050usize;
    let total_syms = n_stab + 2;
    let strtab = b"\0_ptrace\0_OBJC_CLASS_$_FIRCrashlytics\0";
    let ptrace_strx = 1u32;
    let crashlytics_strx = 9u32;
    let sym_cmd_sz = 24usize;
    let dysym_cmd_sz = 80usize;
    let text_cmd_sz = 72usize + 80usize;
    let linkedit_cmd_sz = 72usize;
    let sizeofcmds = text_cmd_sz + linkedit_cmd_sz + sym_cmd_sz + dysym_cmd_sz;
    let text_off = 0x1000usize;
    let symoff = 0x2000usize;
    let symtab_bytes = total_syms * 16;
    let stroff = symoff + symtab_bytes;
    let total_len = stroff + strtab.len();
    let mut big_debug = vec![0u8; total_len];
    big_debug[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
    big_debug[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
    big_debug[12..16].copy_from_slice(&2u32.to_le_bytes());
    big_debug[16..20].copy_from_slice(&4u32.to_le_bytes());
    big_debug[20..24].copy_from_slice(&(sizeofcmds as u32).to_le_bytes());
    let c0 = 32usize;
    big_debug[c0..c0 + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
    big_debug[c0 + 4..c0 + 8].copy_from_slice(&(text_cmd_sz as u32).to_le_bytes());
    big_debug[c0 + 8..c0 + 14].copy_from_slice(b"__TEXT");
    big_debug[c0 + 32..c0 + 40].copy_from_slice(&(symoff as u64).to_le_bytes());
    big_debug[c0 + 48..c0 + 56].copy_from_slice(&(symoff as u64).to_le_bytes());
    big_debug[c0 + 64..c0 + 68].copy_from_slice(&1u32.to_le_bytes());
    let s0 = c0 + 72;
    big_debug[s0..s0 + 6].copy_from_slice(b"__text");
    big_debug[s0 + 16..s0 + 22].copy_from_slice(b"__TEXT");
    big_debug[s0 + 40..s0 + 48].copy_from_slice(&4u64.to_le_bytes());
    big_debug[s0 + 48..s0 + 52].copy_from_slice(&(text_off as u32).to_le_bytes());
    let c1 = c0 + text_cmd_sz;
    big_debug[c1..c1 + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
    big_debug[c1 + 4..c1 + 8].copy_from_slice(&(linkedit_cmd_sz as u32).to_le_bytes());
    big_debug[c1 + 8..c1 + 18].copy_from_slice(b"__LINKEDIT");
    big_debug[c1 + 32..c1 + 40].copy_from_slice(&((total_len - symoff) as u64).to_le_bytes());
    big_debug[c1 + 40..c1 + 48].copy_from_slice(&(symoff as u64).to_le_bytes());
    big_debug[c1 + 48..c1 + 56].copy_from_slice(&((total_len - symoff) as u64).to_le_bytes());
    let c2 = c1 + linkedit_cmd_sz;
    big_debug[c2..c2 + 4].copy_from_slice(&LC_SYMTAB.to_le_bytes());
    big_debug[c2 + 4..c2 + 8].copy_from_slice(&(sym_cmd_sz as u32).to_le_bytes());
    big_debug[c2 + 8..c2 + 12].copy_from_slice(&(symoff as u32).to_le_bytes());
    big_debug[c2 + 12..c2 + 16].copy_from_slice(&(total_syms as u32).to_le_bytes());
    big_debug[c2 + 16..c2 + 20].copy_from_slice(&(stroff as u32).to_le_bytes());
    big_debug[c2 + 20..c2 + 24].copy_from_slice(&(strtab.len() as u32).to_le_bytes());
    let c3 = c2 + sym_cmd_sz;
    big_debug[c3..c3 + 4].copy_from_slice(&LC_DYSYMTAB.to_le_bytes());
    big_debug[c3 + 4..c3 + 8].copy_from_slice(&(dysym_cmd_sz as u32).to_le_bytes());
    big_debug[c3 + 8..c3 + 12].copy_from_slice(&0u32.to_le_bytes()); // ilocalsym
    big_debug[c3 + 12..c3 + 16].copy_from_slice(&(n_stab as u32).to_le_bytes()); // nlocalsym
    big_debug[c3 + 16..c3 + 20].copy_from_slice(&(n_stab as u32).to_le_bytes()); // iextdefsym
    big_debug[c3 + 20..c3 + 24].copy_from_slice(&1u32.to_le_bytes()); // nextdefsym
    big_debug[c3 + 24..c3 + 28].copy_from_slice(&((n_stab + 1) as u32).to_le_bytes()); // iundefsym
    big_debug[c3 + 28..c3 + 32].copy_from_slice(&1u32.to_le_bytes()); // nundefsym
                                                                      // Mark first n_stab records as N_STAB (0x20); write extdef + undef at the tail.
    for i in 0..n_stab {
        big_debug[symoff + i * 16 + 4] = 0x20;
    }
    let ext_p = symoff + n_stab * 16;
    big_debug[ext_p..ext_p + 4].copy_from_slice(&crashlytics_strx.to_le_bytes());
    big_debug[ext_p + 4] = 0x0f;
    big_debug[ext_p + 5] = 1;
    let undef_p = symoff + (n_stab + 1) * 16;
    big_debug[undef_p..undef_p + 4].copy_from_slice(&ptrace_strx.to_le_bytes());
    big_debug[undef_p + 4] = 0x01;
    big_debug[stroff..stroff + strtab.len()].copy_from_slice(strtab);

    let big_path = td.path().join("MonolithicDebugApp");
    fs::write(&big_path, &big_debug).unwrap();
    let big_summary =
        inspect_macho_file_runtime_compat(&big_path, &["_ptrace"], &["FIRCrashlytics"], &[])
            .unwrap();
    assert!(!big_summary.truncated, "{big_summary:?}");
    assert_eq!(big_summary.scanned_symbols, 2);
    assert_eq!(
        big_summary.matched_symbol_needles,
        vec!["FIRCrashlytics", "_ptrace"]
    );

    // 3b. Large Debug string table (>32 MiB) with LC_DYSYMTAB still finds `_ptrace` (scanned
    //     first via iundefsym) and `FIRCrashlytics` via bounded streaming
    //     `scan_symtab_sorted_strtab` without allocating the full >32 MiB string table.
    {
        let huge_strsize = 33usize * 1024 * 1024;
        let symoff_h = 0x2000usize;
        let stroff_h = symoff_h + 2 * 16;
        let ptrace_off = huge_strsize - 64;
        let crash_off = huge_strsize - 32;
        let mut hdr_part = vec![0u8; stroff_h];
        hdr_part[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        hdr_part[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
        hdr_part[12..16].copy_from_slice(&2u32.to_le_bytes());
        hdr_part[16..20].copy_from_slice(&4u32.to_le_bytes());
        hdr_part[20..24].copy_from_slice(&(sizeofcmds as u32).to_le_bytes());
        let total_huge = stroff_h + huge_strsize;
        hdr_part[c0..c0 + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
        hdr_part[c0 + 4..c0 + 8].copy_from_slice(&(text_cmd_sz as u32).to_le_bytes());
        hdr_part[c0 + 8..c0 + 14].copy_from_slice(b"__TEXT");
        hdr_part[c0 + 32..c0 + 40].copy_from_slice(&(symoff_h as u64).to_le_bytes());
        hdr_part[c0 + 48..c0 + 56].copy_from_slice(&(symoff_h as u64).to_le_bytes());
        hdr_part[c0 + 64..c0 + 68].copy_from_slice(&1u32.to_le_bytes());
        hdr_part[s0..s0 + 6].copy_from_slice(b"__text");
        hdr_part[s0 + 16..s0 + 22].copy_from_slice(b"__TEXT");
        hdr_part[s0 + 40..s0 + 48].copy_from_slice(&4u64.to_le_bytes());
        hdr_part[s0 + 48..s0 + 52].copy_from_slice(&(text_off as u32).to_le_bytes());
        hdr_part[c1..c1 + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
        hdr_part[c1 + 4..c1 + 8].copy_from_slice(&(linkedit_cmd_sz as u32).to_le_bytes());
        hdr_part[c1 + 8..c1 + 18].copy_from_slice(b"__LINKEDIT");
        hdr_part[c1 + 32..c1 + 40].copy_from_slice(&((total_huge - symoff_h) as u64).to_le_bytes());
        hdr_part[c1 + 40..c1 + 48].copy_from_slice(&(symoff_h as u64).to_le_bytes());
        hdr_part[c1 + 48..c1 + 56].copy_from_slice(&((total_huge - symoff_h) as u64).to_le_bytes());
        hdr_part[c2..c2 + 4].copy_from_slice(&LC_SYMTAB.to_le_bytes());
        hdr_part[c2 + 4..c2 + 8].copy_from_slice(&(sym_cmd_sz as u32).to_le_bytes());
        hdr_part[c2 + 8..c2 + 12].copy_from_slice(&(symoff_h as u32).to_le_bytes());
        hdr_part[c2 + 12..c2 + 16].copy_from_slice(&2u32.to_le_bytes());
        hdr_part[c2 + 16..c2 + 20].copy_from_slice(&(stroff_h as u32).to_le_bytes());
        hdr_part[c2 + 20..c2 + 24].copy_from_slice(&(huge_strsize as u32).to_le_bytes());
        hdr_part[c3..c3 + 4].copy_from_slice(&LC_DYSYMTAB.to_le_bytes());
        hdr_part[c3 + 4..c3 + 8].copy_from_slice(&(dysym_cmd_sz as u32).to_le_bytes());
        hdr_part[c3 + 16..c3 + 20].copy_from_slice(&0u32.to_le_bytes()); // iextdefsym
        hdr_part[c3 + 20..c3 + 24].copy_from_slice(&1u32.to_le_bytes()); // nextdefsym
        hdr_part[c3 + 24..c3 + 28].copy_from_slice(&1u32.to_le_bytes()); // iundefsym
        hdr_part[c3 + 28..c3 + 32].copy_from_slice(&1u32.to_le_bytes()); // nundefsym
                                                                         // sym 0 (extdef): FIRCrashlytics; sym 1 (undef): _ptrace
        hdr_part[symoff_h..symoff_h + 4].copy_from_slice(&(crash_off as u32).to_le_bytes());
        hdr_part[symoff_h + 4] = 0x0f;
        hdr_part[symoff_h + 5] = 1;
        hdr_part[symoff_h + 16..symoff_h + 20].copy_from_slice(&(ptrace_off as u32).to_le_bytes());
        hdr_part[symoff_h + 20] = 0x01;

        let huge_path = td.path().join("HugeStrtabDebugApp");
        let mut f = fs::File::create(&huge_path).unwrap();
        use std::io::{Seek, SeekFrom, Write};
        f.write_all(&hdr_part).unwrap();
        f.set_len(total_huge as u64).unwrap();
        f.seek(SeekFrom::Start((stroff_h + ptrace_off) as u64))
            .unwrap();
        f.write_all(b"_ptrace\0").unwrap();
        f.seek(SeekFrom::Start((stroff_h + crash_off) as u64))
            .unwrap();
        f.write_all(b"_OBJC_CLASS_$_FIRCrashlytics\0").unwrap();
        drop(f);

        let huge_summary =
            inspect_macho_file_runtime_compat(&huge_path, &["_ptrace"], &["FIRCrashlytics"], &[])
                .unwrap();
        assert!(!huge_summary.truncated, "{huge_summary:?}");
        assert_eq!(huge_summary.scanned_symbols, 2);
        assert_eq!(
            huge_summary.matched_symbol_needles,
            vec!["FIRCrashlytics", "_ptrace"]
        );

        // 3c. Bounded 16384-byte symbol stream cap crossing a multi-byte UTF-8 character at byte
        //     16384: salvages the valid prefix for substring matching, marks `truncated = true`,
        //     skips `exact_symbols` against the truncated prefix, and ignores genuinely invalid
        //     UTF-8 (`error_len().is_some()`).
        let split_off = huge_strsize - 40_000;
        let bad_utf8_off = huge_strsize - 20_000;
        let mut hdr_utf8 = hdr_part.clone();
        hdr_utf8[symoff_h..symoff_h + 4].copy_from_slice(&(split_off as u32).to_le_bytes());
        hdr_utf8[symoff_h + 16..symoff_h + 20]
            .copy_from_slice(&(bad_utf8_off as u32).to_le_bytes());

        let mut valid_prefix = String::from("_OBJC_CLASS_$_FIRCrashlytics_");
        while valid_prefix.len() < 16_382 {
            valid_prefix.push('a');
        }
        assert_eq!(valid_prefix.len(), 16_382);
        let mut split_sym_bytes = valid_prefix.as_bytes().to_vec();
        // 3-byte UTF-8 char starts at byte 16382 and spans bytes 16382..16385 (cut at byte 16384).
        split_sym_bytes.extend_from_slice("\u{4E00}".as_bytes());
        split_sym_bytes.extend_from_slice(b"_tail_beyond_16384_bytes_padding_0123456789\0");
        assert!(split_sym_bytes.len() > 16_420);

        let mut bad_utf8_sym_bytes = b"_OBJC_CLASS_$_IOSSecuritySuite_".to_vec();
        bad_utf8_sym_bytes.push(0xFF);
        bad_utf8_sym_bytes.extend(std::iter::repeat_n(b'b', 16_400));
        bad_utf8_sym_bytes.push(0);

        let utf8_path = td.path().join("HugeStrtabSplitUtf8App");
        let mut uf = fs::File::create(&utf8_path).unwrap();
        uf.write_all(&hdr_utf8).unwrap();
        uf.set_len(total_huge as u64).unwrap();
        uf.seek(SeekFrom::Start((stroff_h + split_off) as u64))
            .unwrap();
        uf.write_all(&split_sym_bytes).unwrap();
        uf.seek(SeekFrom::Start((stroff_h + bad_utf8_off) as u64))
            .unwrap();
        uf.write_all(&bad_utf8_sym_bytes).unwrap();
        drop(uf);

        let utf8_summary = inspect_macho_file_runtime_compat(
            &utf8_path,
            &[valid_prefix.as_str()],
            &["FIRCrashlytics", "IOSSecuritySuite"],
            &[],
        )
        .unwrap();
        assert!(utf8_summary.truncated, "{utf8_summary:?}");
        assert!(
            utf8_summary
                .truncation_reason
                .as_deref()
                .unwrap_or("")
                .contains("16384-byte"),
            "{utf8_summary:?}"
        );
        assert_eq!(utf8_summary.scanned_symbols, 1, "{utf8_summary:?}");
        assert_eq!(
            utf8_summary.matched_symbol_needles,
            vec!["FIRCrashlytics"],
            "valid 16382-byte prefix must match substring, not exact_symbols, and invalid UTF-8 must be skipped"
        );
    }

    // 4. Out-of-bounds LC_SYMTAB reports `truncated = true` with reason rather than silently skipping.
    let mut bad_symtab = bin.clone();
    // Corrupt LC_SYMTAB strsize to exceed slice length.
    let symtab_pos = bad_symtab
        .windows(8)
        .position(|w| {
            u32::from_le_bytes(w[0..4].try_into().unwrap()) == LC_SYMTAB
                && u32::from_le_bytes(w[4..8].try_into().unwrap()) == 24
        })
        .expect("LC_SYMTAB in fixture");
    bad_symtab[symtab_pos + 20..symtab_pos + 24].copy_from_slice(&0x1000_0000u32.to_le_bytes());
    let bad_path = td.path().join("BadSymtabApp");
    fs::write(&bad_path, &bad_symtab).unwrap();
    let bad_summary = inspect_macho_file_runtime_compat(&bad_path, &["_ptrace"], &[], &[]).unwrap();
    assert!(bad_summary.truncated);
    assert!(bad_summary.truncation_reason.is_some());

    // Clean binary without __RESTRICT or commercial markers returns clean summary.
    let clean = build_synthetic_252_macho64_with_pad(
        0x0100_000c,
        0,
        &[(LC_LOAD_DYLIB, "/usr/lib/libSystem.B.dylib")],
        &[SynthSection {
            seg: "__TEXT",
            sect: "__text",
            data: &[0xc0, 0x03, 0x5f, 0xd6],
        }],
        &[
            SynthSym {
                name: "_main",
                n_type: 0x0f,
                n_sect: 1,
            },
            SynthSym {
                name: "_my_ptrace_helper",
                n_type: 0x0f,
                n_sect: 1,
            },
        ],
        128,
    );
    let clean_path = td.path().join("CleanApp");
    fs::write(&clean_path, &clean).unwrap();
    let clean_summary = inspect_macho_file_runtime_compat(
        &clean_path,
        &["_ptrace"],
        &["FIRCrashlytics", "IOSSecuritySuite"],
        &["Bugly"],
    )
    .unwrap();
    assert!(!clean_summary.truncated);
    assert_eq!(clean_summary.scanned_symbols, 2);
    assert!(clean_summary.matched_symbol_needles.is_empty());

    #[cfg(unix)]
    {
        let link = td.path().join("SymApp");
        std::os::unix::fs::symlink(&bin_path, &link).unwrap();
        assert!(inspect_macho_file_runtime_compat(&link, &[], &[], &[]).is_err());
    }
}

#[test]
fn inspect_macho_file_runtime_compat_streams_large_strtab_without_truncation_or_nstab_false_positives(
) {
    use std::io::{Seek, SeekFrom, Write};

    let td = tempfile::tempdir().unwrap();
    let huge_strsize: usize = 33 * 1024 * 1024;
    let filler_syms: usize = 55_500;
    let n_stab_syms: usize = 3;
    // Extra non-N_STAB symbols:
    //  0: long (>5000 B) mangled Swift symbol near start
    //  1: symbol straddling a 256 KiB chunk boundary (offset 256 KiB - 16)
    //  2: suffix-shared outer symbol `_outer_suffix_probe`
    //  3: suffix-shared inner symbol `_suffix_probe` (starts inside outer symbol)
    //  4: substring match near end of >32 MiB strtab
    //  5: exact match near end of >32 MiB strtab
    let extra_non_stab: usize = 6;
    let total_non_stab = filler_syms + extra_non_stab;
    let total_syms = n_stab_syms + total_non_stab;

    let text_cmd_sz = 72usize + 80usize;
    let linkedit_cmd_sz = 72usize;
    let sym_cmd_sz = 24usize;
    let dysym_cmd_sz = 80usize;
    let sizeofcmds = text_cmd_sz + linkedit_cmd_sz + sym_cmd_sz + dysym_cmd_sz;
    let text_off = 0x1000usize;
    let symoff = 0x2000usize;
    let stroff = symoff + total_syms * 16;
    let total_len = stroff + huge_strsize;

    let mut hdr_and_syms = vec![0u8; stroff];
    hdr_and_syms[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
    hdr_and_syms[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
    hdr_and_syms[12..16].copy_from_slice(&2u32.to_le_bytes());
    hdr_and_syms[16..20].copy_from_slice(&4u32.to_le_bytes());
    hdr_and_syms[20..24].copy_from_slice(&(sizeofcmds as u32).to_le_bytes());
    let c0 = 32usize;
    hdr_and_syms[c0..c0 + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
    hdr_and_syms[c0 + 4..c0 + 8].copy_from_slice(&(text_cmd_sz as u32).to_le_bytes());
    hdr_and_syms[c0 + 8..c0 + 14].copy_from_slice(b"__TEXT");
    hdr_and_syms[c0 + 32..c0 + 40].copy_from_slice(&(symoff as u64).to_le_bytes());
    hdr_and_syms[c0 + 48..c0 + 56].copy_from_slice(&(symoff as u64).to_le_bytes());
    hdr_and_syms[c0 + 64..c0 + 68].copy_from_slice(&1u32.to_le_bytes());
    let s0 = c0 + 72;
    hdr_and_syms[s0..s0 + 6].copy_from_slice(b"__text");
    hdr_and_syms[s0 + 16..s0 + 22].copy_from_slice(b"__TEXT");
    hdr_and_syms[s0 + 40..s0 + 48].copy_from_slice(&4u64.to_le_bytes());
    hdr_and_syms[s0 + 48..s0 + 52].copy_from_slice(&(text_off as u32).to_le_bytes());
    let c1 = c0 + text_cmd_sz;
    hdr_and_syms[c1..c1 + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
    hdr_and_syms[c1 + 4..c1 + 8].copy_from_slice(&(linkedit_cmd_sz as u32).to_le_bytes());
    hdr_and_syms[c1 + 8..c1 + 18].copy_from_slice(b"__LINKEDIT");
    hdr_and_syms[c1 + 32..c1 + 40].copy_from_slice(&((total_len - symoff) as u64).to_le_bytes());
    hdr_and_syms[c1 + 40..c1 + 48].copy_from_slice(&(symoff as u64).to_le_bytes());
    hdr_and_syms[c1 + 48..c1 + 56].copy_from_slice(&((total_len - symoff) as u64).to_le_bytes());
    let c2 = c1 + linkedit_cmd_sz;
    hdr_and_syms[c2..c2 + 4].copy_from_slice(&LC_SYMTAB.to_le_bytes());
    hdr_and_syms[c2 + 4..c2 + 8].copy_from_slice(&(sym_cmd_sz as u32).to_le_bytes());
    hdr_and_syms[c2 + 8..c2 + 12].copy_from_slice(&(symoff as u32).to_le_bytes());
    hdr_and_syms[c2 + 12..c2 + 16].copy_from_slice(&(total_syms as u32).to_le_bytes());
    hdr_and_syms[c2 + 16..c2 + 20].copy_from_slice(&(stroff as u32).to_le_bytes());
    hdr_and_syms[c2 + 20..c2 + 24].copy_from_slice(&(huge_strsize as u32).to_le_bytes());
    let c3 = c2 + sym_cmd_sz;
    hdr_and_syms[c3..c3 + 4].copy_from_slice(&LC_DYSYMTAB.to_le_bytes());
    hdr_and_syms[c3 + 4..c3 + 8].copy_from_slice(&(dysym_cmd_sz as u32).to_le_bytes());
    hdr_and_syms[c3 + 8..c3 + 12].copy_from_slice(&0u32.to_le_bytes()); // ilocalsym
    hdr_and_syms[c3 + 12..c3 + 16].copy_from_slice(&(n_stab_syms as u32).to_le_bytes()); // nlocalsym
    hdr_and_syms[c3 + 16..c3 + 20].copy_from_slice(&(n_stab_syms as u32).to_le_bytes()); // iextdefsym
    hdr_and_syms[c3 + 20..c3 + 24].copy_from_slice(&((total_non_stab - 1) as u32).to_le_bytes()); // nextdefsym
    hdr_and_syms[c3 + 24..c3 + 28].copy_from_slice(&((total_syms - 1) as u32).to_le_bytes()); // iundefsym
    hdr_and_syms[c3 + 28..c3 + 32].copy_from_slice(&1u32.to_le_bytes()); // nundefsym

    let mut writes: Vec<(usize, Vec<u8>)> = Vec::new();
    let mut set_nlist = |idx: usize, strx: usize, n_type: u8, n_sect: u8| {
        let p = symoff + idx * 16;
        hdr_and_syms[p..p + 4].copy_from_slice(&(strx as u32).to_le_bytes());
        hdr_and_syms[p + 4] = n_type;
        hdr_and_syms[p + 5] = n_sect;
    };

    // 3 N_STAB debug strings containing sensitive markers that MUST NOT be matched!
    let stab0_off = 16usize;
    let stab1_off = 128usize;
    let stab2_off = 256usize;
    writes.push((stab0_off, b"/src/vendor/Sentry/SentrySDK.swift\0".to_vec()));
    writes.push((stab1_off, b"/src/vendor/Appdome/Protected.swift\0".to_vec()));
    writes.push((stab2_off, b"_ptrace_stab_only_debug\0".to_vec()));
    set_nlist(0, stab0_off, 0x64, 0); // N_SO (N_STAB)
    set_nlist(1, stab1_off, 0x64, 0); // N_SO (N_STAB)
    set_nlist(2, stab2_off, 0x66, 0); // N_OSO (N_STAB)

    // 55,500 distinct non-N_STAB filler symbols packed sequentially starting at 1024.
    let cursor = 1024usize;
    let mut filler_blob = Vec::with_capacity(filler_syms * 12);
    for i in 0..filler_syms {
        let sym_off = cursor + filler_blob.len();
        set_nlist(n_stab_syms + i, sym_off, 0x0f, 1);
        let s = format!("_f{i:06}\0");
        filler_blob.extend_from_slice(s.as_bytes());
    }
    writes.push((cursor, filler_blob));

    // Extra 0: 5,200-byte mangled Swift symbol (>256 B and >4096 B, matching real large Swift apps).
    let long_swift_off = 2 * 1024 * 1024;
    let mut long_swift = String::from("_$s12HugeAppSuite");
    while long_swift.len() < 5_160 {
        long_swift.push_str("GenericParamType0123");
    }
    long_swift.push_str("DeepSwiftNeedleTailF\0");
    assert!(long_swift.len() > 5_100);
    writes.push((long_swift_off, long_swift.as_bytes().to_vec()));
    set_nlist(n_stab_syms + filler_syms, long_swift_off, 0x0f, 1);

    // Extra 1: symbol straddling a 256 KiB chunk boundary relative to long_swift_off.
    let boundary_off = long_swift_off + 256 * 1024 - 16;
    writes.push((
        boundary_off,
        b"_cross_chunk_boundary_IOSSecuritySuite_sym\0".to_vec(),
    ));
    set_nlist(n_stab_syms + filler_syms + 1, boundary_off, 0x0f, 1);

    // Extra 2 & 3: suffix-shared symbols in the same NUL-terminated string.
    let suffix_outer_off = 16 * 1024 * 1024;
    let suffix_inner_off = suffix_outer_off + "_outer".len();
    writes.push((suffix_outer_off, b"_outer_suffix_probe\0".to_vec()));
    set_nlist(n_stab_syms + filler_syms + 2, suffix_outer_off, 0x0f, 1);
    set_nlist(n_stab_syms + filler_syms + 3, suffix_inner_off, 0x0f, 1);

    // Extra 4 & 5: substring + exact symbols near the very end of the 33 MiB strtab.
    let tail_sub_off = huge_strsize - 256;
    let tail_exact_off = huge_strsize - 64;
    writes.push((tail_sub_off, b"_OBJC_CLASS_$_FIRCrashlytics\0".to_vec()));
    writes.push((tail_exact_off, b"_ptrace\0".to_vec()));
    set_nlist(n_stab_syms + filler_syms + 4, tail_sub_off, 0x0f, 1);
    set_nlist(n_stab_syms + filler_syms + 5, tail_exact_off, 0x01, 0);

    let path = td.path().join("LargeStreamingApp");
    let mut f = fs::File::create(&path).unwrap();
    f.write_all(&hdr_and_syms).unwrap();
    f.set_len(total_len as u64).unwrap();
    for (rel_off, data) in writes {
        f.seek(SeekFrom::Start((stroff + rel_off) as u64)).unwrap();
        f.write_all(&data).unwrap();
    }
    drop(f);

    let summary = inspect_macho_file_runtime_compat(
        &path,
        &["_ptrace", "_suffix_probe", "_ptrace_stab_only_debug"],
        &[
            "FIRCrashlytics",
            "DeepSwiftNeedleTail",
            "IOSSecuritySuite",
            "Sentry",
            "Appdome",
        ],
        &[],
    )
    .unwrap();
    assert!(!summary.truncated, "{summary:?}");
    assert_eq!(summary.truncation_reason, None);
    assert_eq!(summary.scanned_symbols, total_non_stab);
    assert_eq!(
        summary.matched_symbol_needles,
        vec![
            "DeepSwiftNeedleTail",
            "FIRCrashlytics",
            "IOSSecuritySuite",
            "_ptrace",
            "_suffix_probe",
        ],
        "must match all non-N_STAB symbols (>55k syms, >5 KiB Swift symbol, chunk boundary, suffix-shared, tail) and NEVER match N_STAB debug paths"
    );
}

fn build_thin64_object_with_symbols(syms: &[(&str, u8, u8, u64)]) -> Vec<u8> {
    let sizeofcmds: u32 = 24;
    let symoff: u32 = 32 + sizeofcmds;
    let mut strtab = vec![0u8];
    let mut sym_entries = Vec::with_capacity(syms.len() * 16);
    for &(name, n_type, n_sect, n_value) in syms {
        let strx = strtab.len() as u32;
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
        sym_entries.extend_from_slice(&strx.to_le_bytes());
        sym_entries.push(n_type);
        sym_entries.push(n_sect);
        sym_entries.extend_from_slice(&0u16.to_le_bytes());
        sym_entries.extend_from_slice(&n_value.to_le_bytes());
    }
    let stroff: u32 = symoff + sym_entries.len() as u32;
    let strsize: u32 = strtab.len() as u32;

    let mut out = Vec::new();
    out.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
    out.extend_from_slice(&0x0100_000cu32.to_le_bytes()); // arm64
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes()); // MH_OBJECT
    out.extend_from_slice(&1u32.to_le_bytes()); // ncmds
    out.extend_from_slice(&sizeofcmds.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());

    out.extend_from_slice(&LC_SYMTAB.to_le_bytes());
    out.extend_from_slice(&24u32.to_le_bytes());
    out.extend_from_slice(&symoff.to_le_bytes());
    out.extend_from_slice(&(syms.len() as u32).to_le_bytes());
    out.extend_from_slice(&stroff.to_le_bytes());
    out.extend_from_slice(&strsize.to_le_bytes());

    out.extend_from_slice(&sym_entries);
    out.extend_from_slice(&strtab);
    out
}

#[test]
fn scan_macho_archive_or_object_symbols_classifies_defined_undefined_archives_and_rejects_bitcode()
{
    let obj_main = build_thin64_object_with_symbols(&[
        ("_main", 0x0f, 1, 0x0),                 // N_SECT | N_EXT (defined)
        ("_tentative_global", 0x01, 0, 8),       // N_UNDF | N_EXT, n_value != 0 (common -> defined)
        ("_static_local", 0x0e, 1, 0x10),        // N_SECT, local (ignored)
        ("_debug_stab", 0x20, 0, 0),             // N_STAB (ignored)
        ("__mh_execute_header", 0x01, 0, 0),     // N_UNDF | N_EXT, n_value == 0 (undefined)
        ("__dyld_get_image_header", 0x01, 0, 0), // undefined
    ]);
    let obj_helper = build_thin64_object_with_symbols(&[
        ("_helper_fn", 0x1f, 1, 0x0), // N_SECT | N_PEXT | N_EXT (defined)
        ("__NSGetMachExecuteHeader", 0x01, 0, 0), // undefined
    ]);

    // 1. Unfiltered thin object scan
    let scan_thin = scan_macho_archive_or_object_symbols(&obj_main, None, None).unwrap();
    assert!(scan_thin.defined_external.contains("_main"));
    assert!(scan_thin.exported_external.contains("_main"));
    assert!(scan_thin.defined_external.contains("_tentative_global"));
    assert!(!scan_thin.defined_external.contains("_static_local"));
    assert!(!scan_thin.defined_external.contains("_debug_stab"));
    assert!(scan_thin.undefined_external.contains("__mh_execute_header"));
    assert!(scan_thin
        .undefined_external
        .contains("__dyld_get_image_header"));
    assert!(!scan_thin.undefined_external.contains("_tentative_global"));

    let scan_hidden = scan_macho_archive_or_object_symbols(&obj_helper, None, None).unwrap();
    assert!(scan_hidden.defined_external.contains("_helper_fn"));
    assert!(
        !scan_hidden.exported_external.contains("_helper_fn"),
        "N_PEXT hidden symbol must not appear in exported_external"
    );

    // 2. Filtered BSD static archive scan
    let archive = build_bsd_archive(&[
        ("__.SYMDEF SORTED", &[0u8; 8]),
        ("Main.o", &obj_main),
        ("Helper.o", &obj_helper),
    ]);
    let filtered = scan_macho_archive_or_object_symbols(
        &archive,
        Some(&["_main"]),
        Some(&["__mh_execute_header", "__NSGetMachExecuteHeader"]),
    )
    .unwrap();
    assert_eq!(
        filtered.defined_external,
        std::collections::BTreeSet::from(["_main".to_string()])
    );
    assert_eq!(
        filtered.undefined_external,
        std::collections::BTreeSet::from([
            "__NSGetMachExecuteHeader".to_string(),
            "__mh_execute_header".to_string(),
        ])
    );

    // 3. Universal FAT archive + file wrapper (including symlinked `.a`)
    let fat_ar = wrap_fat64(&[(0x0100_000c, 0, &archive)]);
    let td = tempfile::tempdir().unwrap();
    let real_ar = td.path().join("libReal.a");
    fs::write(&real_ar, &fat_ar).unwrap();
    let scanned_file =
        scan_macho_archive_or_object_symbols_file(&real_ar, Some(&["_main"]), None).unwrap();
    assert!(scanned_file.defined_external.contains("_main"));
    assert!(scanned_file
        .undefined_external
        .contains("__NSGetMachExecuteHeader"));

    #[cfg(unix)]
    {
        let sym_ar = td.path().join("libLink.a");
        std::os::unix::fs::symlink(&real_ar, &sym_ar).unwrap();
        let via_link =
            scan_macho_archive_or_object_symbols_file(&sym_ar, Some(&["_main"]), None).unwrap();
        assert_eq!(via_link, scanned_file);
    }

    // 4. Archive containing an LLVM bitcode member fails closed
    let bitcode_member = b"\xDE\xC0\x17\x0Bbitcode-payload";
    let lto_archive = build_bsd_archive(&[("Lto.o", bitcode_member)]);
    assert!(scan_macho_archive_or_object_symbols(&lto_archive, None, None).is_err());
}

fn strtab_token_strategy() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        Just(b"\0".to_vec()),
        Just(b"_ptrace\0".to_vec()),
        Just(b"SentrySDK\0".to_vec()),
        Just(b"prefix_Sentry_suffix\0".to_vec()),
        Just(b"abcdefghijklmno".to_vec()),
        Just("αβγδεζηθ\0".as_bytes().to_vec()),
        Just(vec![0xff, 0xfe, b'A', 0]),
        Just(b"tail_no_nul".to_vec()),
        proptest::collection::vec(prop_oneof![Just(0u8), b'a'..=b'z', Just(b'_')], 1..=28),
    ]
}

proptest! {
    #![proptest_config(fast_proptest_config())]

    #[test]
    fn prop_scan_symtab_sorted_strtab_matches_naive_oracle(
        chunks in proptest::collection::vec(strtab_token_strategy(), 0..=14),
        raw_offsets in proptest::collection::vec(0usize..220, 0..=40),
        chunk_bytes in 16usize..=48,
        max_sym_bytes in 8usize..=15,
        leading_pad in 0usize..=17,
    ) {
        let mut strtab: Vec<u8> = Vec::new();
        for c in chunks {
            strtab.extend_from_slice(&c);
        }
        let mut offsets: Vec<u32> = raw_offsets
            .into_iter()
            .map(|o| {
                if strtab.is_empty() {
                    o as u32
                } else {
                    (o % (strtab.len() + 6)) as u32
                }
            })
            .collect();
        offsets.sort_unstable();
        offsets.dedup();

        let exact_symbols = ["_ptrace", "SentrySDK", "tail_no_nul"];
        let symbol_substrings = ["Sentry", "abcdefgh", "αβγ"];

        // Naive full-strtab oracle enforcing the exact same `max_sym_bytes` cap and early-stop rule.
        let mut o_exact = [false; 3];
        let mut o_sub = [false; 3];
        let mut o_scanned = 0usize;
        let mut o_truncated = false;
        for &off_u32 in &offsets {
            let off = off_u32 as usize;
            if off >= strtab.len() {
                continue;
            }
            let tail = &strtab[off..];
            let (sym_bytes, sym_trunc) = match tail.iter().position(|&b| b == 0) {
                Some(nul) if nul <= max_sym_bytes => (&tail[..nul], false),
                Some(_) => {
                    o_truncated = true;
                    (&tail[..max_sym_bytes], true)
                }
                None if tail.len() > max_sym_bytes => {
                    o_truncated = true;
                    (&tail[..max_sym_bytes], true)
                }
                None => (tail, false),
            };
            if sym_bytes.is_empty() {
                continue;
            }
            let sym = match std::str::from_utf8(sym_bytes) {
                Ok(s) => s,
                Err(err) if sym_trunc && err.error_len().is_none() && err.valid_up_to() > 0 => {
                    std::str::from_utf8(&sym_bytes[..err.valid_up_to()]).unwrap_or("")
                }
                Err(_) => continue,
            };
            if sym.is_empty() {
                continue;
            }
            o_scanned += 1;
            if !sym_trunc {
                for (i, &e) in exact_symbols.iter().enumerate() {
                    if !o_exact[i] && sym == e {
                        o_exact[i] = true;
                    }
                }
            }
            for (i, &s) in symbol_substrings.iter().enumerate() {
                if !o_sub[i] && sym.contains(s) {
                    o_sub[i] = true;
                }
            }
            if o_exact.iter().all(|&m| m) && o_sub.iter().all(|&m| m) {
                break;
            }
        }

        // Streaming implementation under test with small sliding chunks & non-zero file prefix.
        let mut backing = vec![0x5Au8; leading_pad + 13];
        let slice_offset = leading_pad as u64;
        let stroff = 13usize;
        backing.extend_from_slice(&strtab);
        backing.extend_from_slice(&[0xA5u8; 7]);
        let mut cursor = std::io::Cursor::new(backing.as_slice());

        let mut s_exact = [false; 3];
        let mut s_sub = [false; 3];
        let mut s_scanned = 0usize;
        let mut s_truncated = false;
        let mut s_reason: Option<String> = None;
        let mut scan = super::inject::SymtabStrtabScan {
            exact_symbols: &exact_symbols,
            symbol_substrings: &symbol_substrings,
            exact_matched: &mut s_exact,
            sub_matched: &mut s_sub,
            scanned_symbols: &mut s_scanned,
            truncated: &mut s_truncated,
            truncation_reason: &mut s_reason,
        };
        super::inject::scan_symtab_sorted_strtab_with_limits(
            &mut cursor,
            slice_offset,
            super::inject::SymtabLoc {
                symoff: 0,
                nsyms: offsets.len(),
                stroff,
                strsize: strtab.len(),
            },
            &offsets,
            std::path::Path::new("synthetic-macho"),
            super::inject::StrtabStreamLimits {
                chunk_bytes,
                max_sym_bytes,
            },
            &mut scan,
        )
        .unwrap();

        prop_assert_eq!(s_scanned, o_scanned);
        prop_assert_eq!(s_exact, o_exact);
        prop_assert_eq!(s_sub, o_sub);
        prop_assert_eq!(s_truncated, o_truncated);
        prop_assert_eq!(s_reason.is_some(), o_truncated);
    }
}

#[test]
fn parse_macho_structural_summary_and_entitlements_section() {
    fn lc_dylib_cmd(cmd: u32, path: &str) -> Vec<u8> {
        let mut s = path.as_bytes().to_vec();
        s.push(0);
        let raw_len = 24 + s.len();
        let cmdsize = (raw_len + 7) & !7;
        let mut out = Vec::with_capacity(cmdsize);
        out.extend_from_slice(&cmd.to_le_bytes());
        out.extend_from_slice(&(cmdsize as u32).to_le_bytes());
        out.extend_from_slice(&24u32.to_le_bytes()); // name offset
        out.extend_from_slice(&0u32.to_le_bytes()); // timestamp
        out.extend_from_slice(&0x0001_0000u32.to_le_bytes()); // current_version
        out.extend_from_slice(&0x0001_0000u32.to_le_bytes()); // compat_version
        out.extend_from_slice(&s);
        out.resize(cmdsize, 0);
        out
    }

    fn lc_rpath_cmd(path: &str) -> Vec<u8> {
        let mut s = path.as_bytes().to_vec();
        s.push(0);
        let raw_len = 12 + s.len();
        let cmdsize = (raw_len + 7) & !7;
        let mut out = Vec::with_capacity(cmdsize);
        out.extend_from_slice(&0x8000_001cu32.to_le_bytes()); // LC_RPATH
        out.extend_from_slice(&(cmdsize as u32).to_le_bytes());
        out.extend_from_slice(&12u32.to_le_bytes());
        out.extend_from_slice(&s);
        out.resize(cmdsize, 0);
        out
    }

    fn build_struct_macho64(
        filetype: u32,
        flags: u32,
        ent_xml: Option<&[u8]>,
        include_main: bool,
    ) -> Vec<u8> {
        let mut cmds: Vec<Vec<u8>> = vec![
            lc_dylib_cmd(0x0d, "@rpath/Demo.framework/Demo"), // LC_ID_DYLIB
            lc_dylib_cmd(LC_LOAD_DYLIB, "/usr/lib/libSystem.B.dylib"),
            lc_dylib_cmd(LC_LOAD_WEAK_DYLIB, "@rpath/Optional.framework/Optional"),
            lc_dylib_cmd(LC_REEXPORT_DYLIB, "@rpath/Core.framework/Core"),
            lc_rpath_cmd("@executable_path/Frameworks"),
            lc_rpath_cmd("@loader_path/Frameworks"),
        ];
        if include_main {
            let mut lc_main = vec![0u8; 24];
            lc_main[0..4].copy_from_slice(&0x8000_0028u32.to_le_bytes()); // LC_MAIN
            lc_main[4..8].copy_from_slice(&24u32.to_le_bytes());
            cmds.push(lc_main);
        }

        // Compute header + cmds + optional LC_SEGMENT_64 (72 + 80 = 152 bytes) size.
        let seg_cmdsize = if ent_xml.is_some() { 152u32 } else { 0u32 };
        let base_cmds_len: usize = cmds.iter().map(Vec::len).sum();
        let sizeofcmds = base_cmds_len + seg_cmdsize as usize;
        let payload_off = 32 + sizeofcmds;

        if let Some(xml) = ent_xml {
            let mut seg = vec![0u8; seg_cmdsize as usize];
            seg[0..4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
            seg[4..8].copy_from_slice(&seg_cmdsize.to_le_bytes());
            seg[8..14].copy_from_slice(b"__TEXT");
            seg[32..40].copy_from_slice(&((payload_off + xml.len()) as u64).to_le_bytes()); // vmsize
            seg[48..56].copy_from_slice(&((payload_off + xml.len()) as u64).to_le_bytes()); // filesize
            seg[64..68].copy_from_slice(&1u32.to_le_bytes()); // nsects
                                                              // Section64 at byte 72
            let s = &mut seg[72..152];
            s[0..14].copy_from_slice(b"__entitlements");
            s[16..22].copy_from_slice(b"__TEXT");
            s[40..48].copy_from_slice(&(xml.len() as u64).to_le_bytes()); // size
            s[48..52].copy_from_slice(&(payload_off as u32).to_le_bytes()); // offset
            cmds.push(seg);
        }

        let mut bin = Vec::with_capacity(payload_off + ent_xml.map_or(0, |b| b.len()));
        bin.extend_from_slice(&MH_MAGIC_64.to_be_bytes());
        // MH_MAGIC_64 is 0xfeedfacf big-endian; write little-endian 0xcffaedfe (MH_CIGAM_64 in BE)
        bin.clear();
        bin.extend_from_slice(&0xfeed_facfu32.to_le_bytes());
        bin.extend_from_slice(&0x0100_000cu32.to_le_bytes()); // arm64
        bin.extend_from_slice(&0u32.to_le_bytes());
        bin.extend_from_slice(&filetype.to_le_bytes());
        bin.extend_from_slice(&(cmds.len() as u32).to_le_bytes());
        bin.extend_from_slice(&(sizeofcmds as u32).to_le_bytes());
        bin.extend_from_slice(&flags.to_le_bytes());
        bin.extend_from_slice(&0u32.to_le_bytes()); // reserved
        for c in cmds {
            bin.extend_from_slice(&c);
        }
        if let Some(xml) = ent_xml {
            bin.extend_from_slice(xml);
        }
        bin
    }

    let td = tempfile::tempdir().unwrap();
    let ent_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>com.apple.security.application-groups</key><array><string>group.example.demo</string></array></dict></plist>"#;
    let good_path = td.path().join("Demo");
    fs::write(
        &good_path,
        build_struct_macho64(MH_DYLIB, MH_APP_EXTENSION_SAFE, Some(ent_xml), true),
    )
    .unwrap();

    let slices = parse_macho_structural_summary(&good_path).unwrap();
    assert_eq!(slices.len(), 1);
    let s = &slices[0];
    assert_eq!(s.arch, "arm64");
    assert_eq!(s.filetype, MH_DYLIB);
    assert!(s.is_app_extension_safe());
    assert!(s.has_lc_main);
    assert!(!s.has_code_signature);
    assert_eq!(s.id_dylib.as_deref(), Some("@rpath/Demo.framework/Demo"));
    assert_eq!(
        s.rpaths,
        vec![
            "@executable_path/Frameworks".to_string(),
            "@loader_path/Frameworks".to_string(),
        ]
    );
    assert_eq!(
        s.dylib_loads,
        vec![
            MachoOrderedDylibLoad {
                kind: MachoDylibLoadKind::Load,
                path: "/usr/lib/libSystem.B.dylib".into(),
            },
            MachoOrderedDylibLoad {
                kind: MachoDylibLoadKind::LoadWeak,
                path: "@rpath/Optional.framework/Optional".into(),
            },
            MachoOrderedDylibLoad {
                kind: MachoDylibLoadKind::Reexport,
                path: "@rpath/Core.framework/Core".into(),
            },
        ]
    );
    assert!(s.has_section("__TEXT", "__entitlements"));

    let ent = extract_macho_entitlements_section(&good_path)
        .unwrap()
        .expect("expected __TEXT,__entitlements dictionary");
    assert_eq!(
        ent.get("com.apple.security.application-groups")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|v| v.as_string()),
        Some("group.example.demo")
    );

    // No __TEXT,__entitlements section returns Ok(None).
    let no_ent_path = td.path().join("NoEnt");
    fs::write(
        &no_ent_path,
        build_struct_macho64(MH_EXECUTE, 0, None, false),
    )
    .unwrap();
    assert_eq!(
        extract_macho_entitlements_section(&no_ent_path).unwrap(),
        None
    );
    let no_ent_slices = parse_macho_structural_summary(&no_ent_path).unwrap();
    assert!(!no_ent_slices[0].is_app_extension_safe());
    assert!(!no_ent_slices[0].has_lc_main);

    // Negative fixture: corrupt XML inside __TEXT,__entitlements fails closed.
    let bad_ent_path = td.path().join("BadEnt");
    fs::write(
        &bad_ent_path,
        build_struct_macho64(MH_EXECUTE, 0, Some(b"<not-a-plist"), true),
    )
    .unwrap();
    assert!(extract_macho_entitlements_section(&bad_ent_path).is_err());
}

const _: () = {
    assert!(MH_MAGIC == 0xfeed_face);
    assert!(MH_CIGAM == 0xcefa_edfe);
    assert!(MH_MAGIC_64 == 0xfeed_facf);
    assert!(MH_CIGAM_64 == 0xcffa_edfe);
    assert!(FAT_MAGIC == 0xcafe_babe);
    assert!(FAT_CIGAM == 0xbeba_feca);
    assert!(FAT_MAGIC_64 == 0xcafe_babf);
    assert!(FAT_CIGAM_64 == 0xbfba_feca);
    assert!(LC_SEGMENT == 0x01);
    assert!(LC_SYMTAB == 0x02);
    assert!(LC_DYSYMTAB == 0x0b);
    assert!(LC_LOAD_DYLIB == 0x0c);
    assert!(LC_ID_DYLIB == 0x0d);
    assert!(LC_SEGMENT_64 == 0x19);
    assert!(LC_UUID == 0x1b);
    assert!(LC_CODE_SIGNATURE == 0x1d);
    assert!(LC_LAZY_LOAD_DYLIB == 0x20);
    assert!(LC_DYLD_INFO == 0x22);
    assert!(LC_VERSION_MIN_MACOSX == 0x24);
    assert!(LC_VERSION_MIN_IPHONEOS == 0x25);
    assert!(LC_FUNCTION_STARTS == 0x26);
    assert!(LC_DATA_IN_CODE == 0x29);
    assert!(LC_VERSION_MIN_TVOS == 0x2f);
    assert!(LC_VERSION_MIN_WATCHOS == 0x30);
    assert!(LC_BUILD_VERSION == 0x32);
    assert!(LC_LOAD_WEAK_DYLIB == 0x8000_0018);
    assert!(LC_RPATH == 0x8000_001c);
    assert!(LC_REEXPORT_DYLIB == 0x8000_001f);
    assert!(LC_DYLD_INFO_ONLY == 0x8000_0022);
    assert!(LC_LOAD_UPWARD_DYLIB == 0x8000_0023);
    assert!(LC_DYLD_EXPORTS_TRIE == 0x8000_0033);
    assert!(LC_DYLD_CHAINED_FIXUPS == 0x8000_0034);
    assert!(PLATFORM_MACOS == 1);
    assert!(PLATFORM_IOS == 2);
    assert!(PLATFORM_TVOS == 3);
    assert!(PLATFORM_WATCHOS == 4);
    assert!(PLATFORM_BRIDGEOS == 5);
    assert!(PLATFORM_MACCATALYST == 6);
    assert!(PLATFORM_IOSSIMULATOR == 7);
    assert!(PLATFORM_TVOSSIMULATOR == 8);
    assert!(PLATFORM_WATCHOSSIMULATOR == 9);
    assert!(PLATFORM_DRIVERKIT == 10);
    assert!(PLATFORM_XROS == 11);
    assert!(PLATFORM_XROSSIMULATOR == 12);
};

#[test]
fn parse_macho_header_and_load_commands_handle_valid_and_malformed_slices() {
    // 1. Valid 64-bit little-endian thin slice with two load commands (LC_UUID + LC_RPATH).
    let mut uuid_cmd = Vec::new();
    uuid_cmd.extend_from_slice(&LC_UUID.to_le_bytes());
    uuid_cmd.extend_from_slice(&24u32.to_le_bytes());
    uuid_cmd.extend_from_slice(&[0x42; 16]);

    let rpath_str = b"@executable_path/Frameworks\0";
    let rpath_cmdsize = (12 + rpath_str.len()).div_ceil(8) * 8;
    let mut rpath_cmd = Vec::with_capacity(rpath_cmdsize);
    rpath_cmd.extend_from_slice(&LC_RPATH.to_le_bytes());
    rpath_cmd.extend_from_slice(&(rpath_cmdsize as u32).to_le_bytes());
    rpath_cmd.extend_from_slice(&12u32.to_le_bytes());
    rpath_cmd.extend_from_slice(rpath_str);
    rpath_cmd.resize(rpath_cmdsize, 0);

    let sizeofcmds = (uuid_cmd.len() + rpath_cmd.len()) as u32;
    let mut slice64 = Vec::new();
    slice64.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
    slice64.extend_from_slice(&0x0100_000cu32.to_le_bytes()); // arm64
    slice64.extend_from_slice(&2u32.to_le_bytes()); // arm64e subtype
    slice64.extend_from_slice(&MH_DYLIB.to_le_bytes());
    slice64.extend_from_slice(&2u32.to_le_bytes()); // ncmds
    slice64.extend_from_slice(&sizeofcmds.to_le_bytes());
    slice64.extend_from_slice(&MH_APP_EXTENSION_SAFE.to_le_bytes());
    slice64.extend_from_slice(&0u32.to_le_bytes()); // reserved
    slice64.extend_from_slice(&uuid_cmd);
    slice64.extend_from_slice(&rpath_cmd);
    // Trailing payload bytes after load commands must not disturb parsing.
    slice64.extend_from_slice(&[0xaa; 16]);

    let hdr = parse_macho_header(&slice64).expect("valid 64-bit slice header");
    assert_eq!(
        hdr,
        MachoHeaderInfo {
            is_64: true,
            big_endian: false,
            cputype: 0x0100_000c,
            cpusubtype: 2,
            filetype: MH_DYLIB,
            ncmds: 2,
            sizeofcmds,
            flags: MH_APP_EXTENSION_SAFE,
            header_size: 32,
        }
    );

    let (parsed_hdr, cmds) = parse_macho_load_commands(&slice64).expect("valid load commands");
    assert_eq!(parsed_hdr, hdr);
    assert_eq!(cmds.len(), 2);
    assert_eq!(cmds[0].offset, 32);
    assert_eq!(cmds[0].cmd, LC_UUID);
    assert_eq!(cmds[0].cmdsize, 24);
    assert_eq!(cmds[0].data, uuid_cmd.as_slice());
    assert_eq!(cmds[1].offset, 56);
    assert_eq!(cmds[1].cmd, LC_RPATH);
    assert_eq!(cmds[1].cmdsize, rpath_cmdsize);
    assert_eq!(cmds[1].data, rpath_cmd.as_slice());

    // 2. Valid 32-bit big-endian slice (MH_MAGIC) parses with header_size == 28.
    let mut slice32_be = Vec::new();
    slice32_be.extend_from_slice(&MH_MAGIC.to_be_bytes());
    slice32_be.extend_from_slice(&0x0000_000cu32.to_be_bytes());
    slice32_be.extend_from_slice(&0u32.to_be_bytes());
    slice32_be.extend_from_slice(&MH_EXECUTE.to_be_bytes());
    slice32_be.extend_from_slice(&1u32.to_be_bytes());
    slice32_be.extend_from_slice(&24u32.to_be_bytes());
    slice32_be.extend_from_slice(&0u32.to_be_bytes());
    slice32_be.extend_from_slice(&LC_UUID.to_be_bytes());
    slice32_be.extend_from_slice(&24u32.to_be_bytes());
    slice32_be.extend_from_slice(&[0x99; 16]);
    let (hdr32, cmds32) = parse_macho_load_commands(&slice32_be).expect("valid 32-bit BE slice");
    assert!(!hdr32.is_64);
    assert!(hdr32.big_endian);
    assert_eq!(hdr32.header_size, 28);
    assert_eq!(cmds32.len(), 1);
    assert_eq!(cmds32[0].offset, 28);
    assert_eq!(cmds32[0].cmd, LC_UUID);

    // 3. Truncated headers and unsupported magics must fail closed.
    assert!(parse_macho_header(&[]).is_err());
    assert!(parse_macho_header(&[0xcf, 0xfa, 0xed]).is_err());
    assert!(parse_macho_header(&slice64[..31]).is_err());
    assert!(parse_macho_header(&slice32_be[..27]).is_err());
    let mut fat_magic_buf = vec![0u8; 64];
    fat_magic_buf[..4].copy_from_slice(&FAT_MAGIC.to_be_bytes());
    assert!(parse_macho_header(&fat_magic_buf).is_err());

    // 4. sizeofcmds exceeding slice length fails closed.
    let mut trunc_cmds = slice64[..32 + sizeofcmds as usize - 1].to_vec();
    assert!(parse_macho_header(&trunc_cmds).is_err());
    assert!(parse_macho_load_commands(&trunc_cmds).is_err());
    // u32::MAX sizeofcmds overflow check.
    trunc_cmds[20..24].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(parse_macho_header(&trunc_cmds).is_err());

    // 5. cmdsize < 8 (0 and 4) fails closed.
    for bad_cmdsize in [0u32, 4, 7] {
        let mut bad = slice64.clone();
        bad[36..40].copy_from_slice(&bad_cmdsize.to_le_bytes());
        let err = parse_macho_load_commands(&bad).expect_err("cmdsize < 8 must be rejected");
        assert!(
            err.to_string().contains("invalid Mach-O load command size"),
            "unexpected error for cmdsize={bad_cmdsize}: {err}"
        );
    }

    // 6. cmdsize overflowing past sizeofcmds (both slightly past and u32::MAX) fails closed.
    for overflow_cmdsize in [sizeofcmds + 8, u32::MAX] {
        let mut bad = slice64.clone();
        bad[36..40].copy_from_slice(&overflow_cmdsize.to_le_bytes());
        assert!(
            parse_macho_load_commands(&bad).is_err(),
            "cmdsize={overflow_cmdsize} past sizeofcmds must fail"
        );
    }

    // 7. ncmds claiming an extra command past sizeofcmds fails closed.
    let mut extra_ncmds = slice64.clone();
    extra_ncmds[16..20].copy_from_slice(&3u32.to_le_bytes());
    let err =
        parse_macho_load_commands(&extra_ncmds).expect_err("ncmds exceeding sizeofcmds must fail");
    assert!(
        err.to_string().contains("load command table truncated"),
        "unexpected error: {err}"
    );
}
