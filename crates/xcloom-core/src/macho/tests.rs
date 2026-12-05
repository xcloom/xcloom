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
    for (cmd, expected_plat) in [
        (LC_VERSION_MIN_MACOSX, PLATFORM_MACOS),
        (LC_VERSION_MIN_IPHONEOS, PLATFORM_IOS),
        (LC_VERSION_MIN_TVOS, PLATFORM_TVOS),
        (LC_VERSION_MIN_WATCHOS, PLATFORM_WATCHOS),
    ] {
        let mut s = Vec::new();
        s.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
        s.extend_from_slice(&0x0100_000cu32.to_le_bytes());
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
            "@executable_path/Frameworks/libXCLoomRuntime.dylib",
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
        let _ = inject_lc_load_dylib(&buf, "@executable_path/Frameworks/libXCLoomRuntime.dylib");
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
    let install_name = "@executable_path/Frameworks/libXCLoomRuntime.dylib";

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
    let install_name = "@executable_path/Frameworks/libXCLoomRuntime.dylib";
    // 24 + 50 + 1 = 75 -> aligned up to 8-byte boundary = 80 bytes.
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

    let install_name = "@executable_path/Frameworks/libXCLoomRuntime.dylib";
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
