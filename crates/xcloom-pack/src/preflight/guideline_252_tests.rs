use super::*;

fn build_stripped_macho_64_with_section(segname: &str, sectname: &str) -> Vec<u8> {
    let mut buf = vec![0u8; 4096];
    // Mach-O 64-bit little-endian header (32 bytes)
    buf[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes()); // MH_MAGIC_64
    buf[4..8].copy_from_slice(&0x0100_000Cu32.to_le_bytes()); // CPU_TYPE_ARM64
    buf[8..12].copy_from_slice(&0u32.to_le_bytes());
    buf[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    buf[16..20].copy_from_slice(&1u32.to_le_bytes()); // ncmds = 1 (no LC_SYMTAB)
    buf[20..24].copy_from_slice(&(72u32 + 80u32).to_le_bytes()); // sizeofcmds
    buf[24..28].copy_from_slice(&0u32.to_le_bytes());
    buf[28..32].copy_from_slice(&0u32.to_le_bytes());

    // LC_SEGMENT_64 (72 bytes) + 1 section_64 (80 bytes) = 152 bytes @ offset 32
    buf[32..36].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
    buf[36..40].copy_from_slice(&(72u32 + 80u32).to_le_bytes());
    let seg_bytes = segname.as_bytes();
    let seg_len = seg_bytes.len().min(16);
    buf[40..40 + seg_len].copy_from_slice(&seg_bytes[..seg_len]);
    buf[56..64].copy_from_slice(&0x1_0000_4000u64.to_le_bytes()); // vmaddr
    buf[64..72].copy_from_slice(&0x1000u64.to_le_bytes()); // vmsize
    buf[72..80].copy_from_slice(&0u64.to_le_bytes()); // fileoff
    buf[80..88].copy_from_slice(&0x1000u64.to_le_bytes()); // filesize
    buf[88..92].copy_from_slice(&3u32.to_le_bytes()); // maxprot
    buf[92..96].copy_from_slice(&3u32.to_le_bytes()); // initprot
    buf[96..100].copy_from_slice(&1u32.to_le_bytes()); // nsects = 1
    buf[100..104].copy_from_slice(&0u32.to_le_bytes()); // flags

    // section_64 @ offset 104
    let sect_bytes = sectname.as_bytes();
    let sect_len = sect_bytes.len().min(16);
    buf[104..104 + sect_len].copy_from_slice(&sect_bytes[..sect_len]);
    buf[120..120 + seg_len].copy_from_slice(&seg_bytes[..seg_len]);
    buf[136..144].copy_from_slice(&0x1_0000_4000u64.to_le_bytes()); // addr
    buf[144..152].copy_from_slice(&16u64.to_le_bytes()); // size
    buf[152..156].copy_from_slice(&0x200u32.to_le_bytes()); // offset
    buf
}

#[test]
fn stripped_macho_with_xcloom_scov_section_triggers_xcloom_252_cov() {
    let td = tempfile::tempdir().unwrap();

    let scov_path = td.path().join("stripped_scov_bin");
    fs::write(
        &scov_path,
        build_stripped_macho_64_with_section("__DATA", "__xcloom_scov"),
    )
    .unwrap();

    let hits = scan_macho_coverage_instrumentation_symbols(&scov_path).unwrap();
    assert!(
        hits.iter().any(|h| h.contains("__DATA,__xcloom_scov")),
        "expected __DATA,__xcloom_scov detection, got: {hits:?}"
    );

    let mut issues = Vec::new();
    scan_macho_252_fail_closed(&scov_path, "App.app/App", false, &mut issues);
    assert!(
        issues
            .iter()
            .any(|i| i.code == "XCLOOM-252-COV" && i.message.contains("__xcloom_scov")),
        "expected XCLOOM-252-COV issue for stripped __DATA,__xcloom_scov Mach-O, got: {issues:?}"
    );

    // Legacy __xcloom_sancov name remains detected too.
    let legacy_path = td.path().join("stripped_sancov_bin");
    fs::write(
        &legacy_path,
        build_stripped_macho_64_with_section("__DATA", "__xcloom_sancov"),
    )
    .unwrap();
    let legacy_hits = scan_macho_coverage_instrumentation_symbols(&legacy_path).unwrap();
    assert!(
        legacy_hits
            .iter()
            .any(|h| h.contains("__DATA,__xcloom_sancov")),
        "expected __DATA,__xcloom_sancov detection, got: {legacy_hits:?}"
    );

    // Clean stripped Mach-O produces zero coverage findings.
    let clean_path = td.path().join("stripped_clean_bin");
    fs::write(
        &clean_path,
        build_stripped_macho_64_with_section("__DATA", "__data"),
    )
    .unwrap();
    let clean_hits = scan_macho_coverage_instrumentation_symbols(&clean_path).unwrap();
    assert!(clean_hits.is_empty(), "unexpected hits: {clean_hits:?}");
}

fn build_macho_64_with_lc_load_dylib(dylib_path: &str) -> Vec<u8> {
    let mut name_bytes = dylib_path.as_bytes().to_vec();
    name_bytes.push(0);
    while !name_bytes.len().is_multiple_of(8) {
        name_bytes.push(0);
    }
    let dylib_cmd_size = (24 + name_bytes.len()) as u32;
    let seg_cmd_size = 72u32 + 80u32;
    let sizeofcmds = seg_cmd_size + dylib_cmd_size;

    let mut buf = vec![0u8; 4096];
    buf[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes()); // MH_MAGIC_64
    buf[4..8].copy_from_slice(&0x0100_000Cu32.to_le_bytes()); // CPU_TYPE_ARM64
    buf[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    buf[16..20].copy_from_slice(&2u32.to_le_bytes()); // ncmds = 2
    buf[20..24].copy_from_slice(&sizeofcmds.to_le_bytes());

    // LC_SEGMENT_64 (__TEXT, __text)
    let mut off = 32usize;
    buf[off..off + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
    buf[off + 4..off + 8].copy_from_slice(&seg_cmd_size.to_le_bytes());
    buf[off + 8..off + 14].copy_from_slice(b"__TEXT");
    buf[off + 24..off + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    buf[off + 32..off + 40].copy_from_slice(&0x1000u64.to_le_bytes());
    buf[off + 48..off + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    buf[off + 64..off + 68].copy_from_slice(&1u32.to_le_bytes());
    let sect_off = off + 72;
    buf[sect_off..sect_off + 6].copy_from_slice(b"__text");
    buf[sect_off + 16..sect_off + 22].copy_from_slice(b"__TEXT");
    buf[sect_off + 32..sect_off + 40].copy_from_slice(&0x1_0000_0400u64.to_le_bytes());
    buf[sect_off + 40..sect_off + 48].copy_from_slice(&16u64.to_le_bytes());
    buf[sect_off + 48..sect_off + 52].copy_from_slice(&0x400u32.to_le_bytes());
    off += seg_cmd_size as usize;

    // LC_LOAD_DYLIB (0x0000_000C)
    buf[off..off + 4].copy_from_slice(&0x0000_000Cu32.to_le_bytes());
    buf[off + 4..off + 8].copy_from_slice(&dylib_cmd_size.to_le_bytes());
    buf[off + 8..off + 12].copy_from_slice(&24u32.to_le_bytes()); // name offset
    buf[off + 24..off + 24 + name_bytes.len()].copy_from_slice(&name_bytes);
    buf
}

fn build_macho_64_with_swift_tx_slot() -> Vec<u8> {
    // Minimal 64-bit Mach-O containing `__DATA,__data` + `LC_SYMTAB` with `_$s4Demo3FooV4bodyQrvgTX`.
    let sym_name = b"\0_$s4Demo3FooV4bodyQrvgTX\0";
    let symoff = 0x400u32;
    let stroff = 0x420u32;
    let seg_cmd_size = 72u32 + 80u32;
    let symtab_cmd_size = 24u32;
    let sizeofcmds = seg_cmd_size + symtab_cmd_size;

    let mut buf = vec![0u8; 4096];
    buf[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
    buf[4..8].copy_from_slice(&0x0100_000Cu32.to_le_bytes());
    buf[12..16].copy_from_slice(&2u32.to_le_bytes());
    buf[16..20].copy_from_slice(&2u32.to_le_bytes());
    buf[20..24].copy_from_slice(&sizeofcmds.to_le_bytes());

    let mut off = 32usize;
    buf[off..off + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
    buf[off + 4..off + 8].copy_from_slice(&seg_cmd_size.to_le_bytes());
    buf[off + 8..off + 14].copy_from_slice(b"__DATA");
    buf[off + 24..off + 32].copy_from_slice(&0x1_0000_4000u64.to_le_bytes());
    buf[off + 32..off + 40].copy_from_slice(&0x1000u64.to_le_bytes());
    buf[off + 48..off + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    buf[off + 64..off + 68].copy_from_slice(&1u32.to_le_bytes());
    let sect_off = off + 72;
    buf[sect_off..sect_off + 6].copy_from_slice(b"__data");
    buf[sect_off + 16..sect_off + 22].copy_from_slice(b"__DATA");
    buf[sect_off + 32..sect_off + 40].copy_from_slice(&0x1_0000_4200u64.to_le_bytes());
    buf[sect_off + 40..sect_off + 48].copy_from_slice(&16u64.to_le_bytes());
    buf[sect_off + 48..sect_off + 52].copy_from_slice(&0x200u32.to_le_bytes());
    off += seg_cmd_size as usize;

    // LC_SYMTAB (0x02)
    buf[off..off + 4].copy_from_slice(&0x0000_0002u32.to_le_bytes());
    buf[off + 4..off + 8].copy_from_slice(&symtab_cmd_size.to_le_bytes());
    buf[off + 8..off + 12].copy_from_slice(&symoff.to_le_bytes());
    buf[off + 12..off + 16].copy_from_slice(&1u32.to_le_bytes()); // nsyms = 1
    buf[off + 16..off + 20].copy_from_slice(&stroff.to_le_bytes());
    buf[off + 20..off + 24].copy_from_slice(&(sym_name.len() as u32).to_le_bytes());

    // nlist_64 (16 bytes) @ symoff: n_strx=1, n_type=N_SECT(0x0E), n_sect=1, n_desc=0, n_value=0x1_0000_4200
    let s = symoff as usize;
    buf[s..s + 4].copy_from_slice(&1u32.to_le_bytes());
    buf[s + 4] = 0x0E; // N_SECT
    buf[s + 5] = 1; // section 1 (__DATA,__data)
    buf[s + 8..s + 16].copy_from_slice(&0x1_0000_4200u64.to_le_bytes());

    // string table @ stroff
    let st = stroff as usize;
    buf[st..st + sym_name.len()].copy_from_slice(sym_name);
    buf
}

#[test]
fn negative_fixtures_reject_hot_kernel_dev_overlay_and_tx_slots_under_guideline_252() {
    let td = tempfile::tempdir().unwrap();

    for dylib in [
        "@executable_path/Frameworks/libXCLoomHotKernel.dylib",
        "@executable_path/Frameworks/libXCLoomDevOverlay.dylib",
    ] {
        let bin = td
            .path()
            .join(dylib.rsplit('/').next().unwrap().replace(".dylib", "_app"));
        fs::write(&bin, build_macho_64_with_lc_load_dylib(dylib)).unwrap();
        let mut issues = Vec::new();
        scan_macho_252_fail_closed(&bin, "App.app/App", false, &mut issues);
        assert!(
            issues
                .iter()
                .any(|i| i.code == "XCLOOM-252-DYLIB" && i.message.contains(dylib)),
            "Guideline 2.5.2 preflight MUST reject `{dylib}`, got: {issues:?}"
        );
        assert!(
            xcloom_core::macho::is_forbidden_252_dylib_name(dylib),
            "is_forbidden_252_dylib_name must flag `{dylib}`"
        );
    }

    let tx_bin = td.path().join("app_with_tx_slot");
    fs::write(&tx_bin, build_macho_64_with_swift_tx_slot()).unwrap();
    let mut tx_issues = Vec::new();
    scan_macho_252_fail_closed(&tx_bin, "App.app/App", false, &mut tx_issues);
    assert!(
        tx_issues.iter().any(|i| i.code == "XCLOOM-252-SYM"
            && i.severity == "error"
            && i.message.contains("swift_implicit_dynamic")
            && i.message.contains("TX")),
        "Guideline 2.5.2 preflight MUST reject Swift dynamic-replacement `_TX` slot, got: {tx_issues:?}"
    );
}
