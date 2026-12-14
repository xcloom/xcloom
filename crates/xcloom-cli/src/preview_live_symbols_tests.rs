use super::*;

/// Build a minimal valid 64-bit little-endian Mach-O containing one `LC_SYMTAB` with the
/// supplied `N_SECT` defined symbol names.
fn synthetic_macho64_with_symbols(symbols: &[&str]) -> Vec<u8> {
    let mut strtab = vec![0u8];
    let mut str_offsets = Vec::with_capacity(symbols.len());
    for sym in symbols {
        str_offsets.push(strtab.len() as u32);
        strtab.extend_from_slice(sym.as_bytes());
        strtab.push(0);
    }

    let hdr_size = 32u32;
    let symtab_cmd_size = 24u32;
    let symoff = hdr_size + symtab_cmd_size;
    let nsyms = symbols.len() as u32;
    let stroff = symoff + nsyms * 16;
    let strsize = strtab.len() as u32;

    let mut buf = Vec::new();
    // mach_header_64 (little-endian)
    buf.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
    buf.extend_from_slice(&0x0100_000cu32.to_le_bytes()); // CPU_TYPE_ARM64
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    buf.extend_from_slice(&1u32.to_le_bytes()); // ncmds = 1
    buf.extend_from_slice(&symtab_cmd_size.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes()); // flags
    buf.extend_from_slice(&0u32.to_le_bytes()); // reserved

    // symtab_command
    buf.extend_from_slice(&LC_SYMTAB.to_le_bytes());
    buf.extend_from_slice(&symtab_cmd_size.to_le_bytes());
    buf.extend_from_slice(&symoff.to_le_bytes());
    buf.extend_from_slice(&nsyms.to_le_bytes());
    buf.extend_from_slice(&stroff.to_le_bytes());
    buf.extend_from_slice(&strsize.to_le_bytes());

    // nlist_64 entries (n_type = 0x0f = N_SECT | N_EXT, n_sect = 1)
    for off in str_offsets {
        buf.extend_from_slice(&off.to_le_bytes());
        buf.push(0x0f); // n_type: N_SECT | N_EXT
        buf.push(1); // n_sect
        buf.extend_from_slice(&0u16.to_le_bytes()); // n_desc
        buf.extend_from_slice(&0x1000u64.to_le_bytes()); // n_value
    }

    buf.extend_from_slice(&strtab);
    buf
}

fn write_minimal_app(dir: &Path, name: &str, macho: &[u8]) -> PathBuf {
    let app = dir.join(format!("{name}.app"));
    fs::create_dir_all(&app).unwrap();
    let plist_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\"><dict>\n\
         <key>CFBundleExecutable</key><string>{name}</string>\n\
         <key>CFBundleIdentifier</key><string>com.example.{name}</string>\n\
         </dict></plist>\n"
    );
    fs::write(app.join("Info.plist"), plist_xml).unwrap();
    fs::write(app.join(name), macho).unwrap();
    app
}

#[test]
fn detects_swift_tx_slots_when_present_and_warns_when_absent() {
    let td = tempfile::tempdir().unwrap();

    let with_tx = synthetic_macho64_with_symbols(&[
        "_$s12XCLoomT3Demo11ContentViewV4bodyQrvg",
        "_$s12XCLoomT3Demo11ContentViewV4bodyQrvgTX",
        "_main",
    ]);
    let app_ready = write_minimal_app(td.path(), "ReadyApp", &with_tx);
    let ready = inspect_app_bundle_swift_tx_slots(&app_ready).unwrap();
    assert!(ready.has_swift_tx_slots);
    assert_eq!(ready.tx_symbol_count, 1);
    assert_eq!(ready.swift_symbol_count, 2);
    assert_eq!(
        ready.sample_tx_symbol.as_deref(),
        Some("_$s12XCLoomT3Demo11ContentViewV4bodyQrvgTX")
    );

    let without_tx =
        synthetic_macho64_with_symbols(&["_$s12XCLoomT3Demo11ContentViewV4bodyQrvg", "_main"]);
    let app_plain = write_minimal_app(td.path(), "PlainApp", &without_tx);
    let plain = inspect_app_bundle_swift_tx_slots(&app_plain).unwrap();
    assert!(!plain.has_swift_tx_slots);
    assert_eq!(plain.tx_symbol_count, 0);
    assert_eq!(plain.swift_symbol_count, 1);

    let warning = format_missing_tx_slots_warning(&plain, true);
    assert!(warning.contains("XCLOOM-PREVIEW-NO-TX-SLOTS"), "{warning}");
    assert!(warning.contains("-enable-implicit-dynamic"), "{warning}");
    assert!(warning.contains("-Wl,-interposable"), "{warning}");
    assert!(
        warning.contains("xcloom preview --live --repo"),
        "{warning}"
    );
}

#[test]
fn scans_debug_dylib_companion_for_swift_tx_slots() {
    let td = tempfile::tempdir().unwrap();
    let app = td.path().join("DebugDylibApp.app");
    fs::create_dir_all(&app).unwrap();
    let plist_xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\"><dict>\n\
         <key>CFBundleExecutable</key><string>DebugDylibApp</string>\n\
         <key>CFBundleIdentifier</key><string>com.example.DebugDylibApp</string>\n\
         </dict></plist>\n";
    fs::write(app.join("Info.plist"), plist_xml).unwrap();

    // Tiny stub executable with 0 Swift symbols that loads @rpath/DebugDylibApp.debug.dylib.
    let mut stub_padded = vec![0u8; 0x2000];
    stub_padded[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
    stub_padded[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
    stub_padded[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    stub_padded[16..20].copy_from_slice(&1u32.to_le_bytes()); // ncmds = 1
    stub_padded[20..24].copy_from_slice(&152u32.to_le_bytes()); // LC_SEGMENT_64 (__TEXT)
    let c0 = 32usize;
    stub_padded[c0..c0 + 4].copy_from_slice(&0x19u32.to_le_bytes());
    stub_padded[c0 + 4..c0 + 8].copy_from_slice(&152u32.to_le_bytes());
    stub_padded[c0 + 8..c0 + 14].copy_from_slice(b"__TEXT");
    stub_padded[c0 + 32..c0 + 40].copy_from_slice(&0x2000u64.to_le_bytes());
    stub_padded[c0 + 48..c0 + 56].copy_from_slice(&0x2000u64.to_le_bytes());
    stub_padded[c0 + 64..c0 + 68].copy_from_slice(&1u32.to_le_bytes());
    let s0 = c0 + 72;
    stub_padded[s0..s0 + 6].copy_from_slice(b"__text");
    stub_padded[s0 + 16..s0 + 22].copy_from_slice(b"__TEXT");
    stub_padded[s0 + 40..s0 + 48].copy_from_slice(&4u64.to_le_bytes());
    stub_padded[s0 + 48..s0 + 52].copy_from_slice(&0x1000u32.to_le_bytes());
    let stub =
        xcloom_core::macho::inject_lc_load_dylib(&stub_padded, "@rpath/DebugDylibApp.debug.dylib")
            .unwrap();
    fs::write(app.join("DebugDylibApp"), &stub).unwrap();

    let debug_dylib = synthetic_macho64_with_symbols(&[
        "_$s13DebugDylibApp11ContentViewV4bodyQrvg",
        "_$s13DebugDylibApp11ContentViewV4bodyQrvgTX",
    ]);
    fs::write(app.join("DebugDylibApp.debug.dylib"), &debug_dylib).unwrap();

    let check = inspect_app_bundle_swift_tx_slots(&app).unwrap();
    assert!(
        check.has_swift_tx_slots,
        "expected TX slots from .debug.dylib companion: {check:?}"
    );
    assert_eq!(check.tx_symbol_count, 1);
    assert_eq!(check.swift_symbol_count, 2);
    assert_eq!(
        check.sample_tx_symbol.as_deref(),
        Some("_$s13DebugDylibApp11ContentViewV4bodyQrvgTX")
    );

    // Missing linked `.debug.dylib` companion must fail closed instead of silently reporting 0 TX slots.
    fs::remove_file(app.join("DebugDylibApp.debug.dylib")).unwrap();
    let err = inspect_app_bundle_swift_tx_slots(&app)
        .expect_err("missing linked debug dylib companion must fail closed");
    assert!(
        matches!(
            err.downcast_ref::<xcloom_core::macho::CodeIdentityError>(),
            Some(xcloom_core::macho::CodeIdentityError::MissingDebugDylibCompanion(_))
        ),
        "expected MissingDebugDylibCompanion, got: {err:#}"
    );
}

#[test]
fn scans_two_layer_code_dylib_for_swift_tx_slots() {
    let td = tempfile::tempdir().unwrap();
    let app = td.path().join("TwoLayerTxApp.app");
    fs::create_dir_all(app.join("Frameworks")).unwrap();
    let plist_xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\"><dict>\n\
         <key>CFBundleExecutable</key><string>TwoLayerTxApp</string>\n\
         <key>CFBundleIdentifier</key><string>com.example.TwoLayerTxApp</string>\n\
         <key>XCLoomCodeDylibRelPath</key><string>Frameworks/libXCLoomAppCode.dylib</string>\n\
         </dict></plist>\n";
    fs::write(app.join("Info.plist"), plist_xml).unwrap();
    let stub = synthetic_macho64_with_symbols(&["_main"]);
    let code_dylib = synthetic_macho64_with_symbols(&[
        "_$s13TwoLayerTxApp11ContentViewV4bodyQrvg",
        "_$s13TwoLayerTxApp11ContentViewV4bodyQrvgTX",
    ]);
    fs::write(app.join("TwoLayerTxApp"), &stub).unwrap();
    fs::write(app.join("Frameworks/libXCLoomAppCode.dylib"), &code_dylib).unwrap();

    let check = inspect_app_bundle_swift_tx_slots(&app).unwrap();
    assert!(check.has_swift_tx_slots);
    assert_eq!(check.tx_symbol_count, 1);
    assert_eq!(
        check.executable_path,
        app.join("Frameworks/libXCLoomAppCode.dylib")
    );
}
