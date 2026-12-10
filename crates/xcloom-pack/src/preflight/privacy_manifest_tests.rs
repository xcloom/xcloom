use super::tests::{
    errors_beyond_adhoc_fixture, issues_beyond_adhoc_fixture, write_fixture_profile,
};
use super::*;
use crate::zip_parallel::pack_directory_to_ipa_zip;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::config::ExportMethod;
use xcloom_core::macho::PLATFORM_IOS;
use xcloom_sign::{sign_app_tree_pure, SigningMaterial};
use xcloom_test_support::PlistWriteNoSyncExt;

const fn pack_apple_ver(major: u16, minor: u8, patch: u8) -> u32 {
    ((major as u32) << 16) | ((minor as u32) << 8) | (patch as u32)
}

#[derive(Default)]
pub(super) struct SyntheticMachoSpec<'a> {
    pub(super) cputype: u32,
    pub(super) cpusubtype: u32,
    pub(super) filetype: u32,
    /// `(symbol_name, n_type)` pairs placed in `LC_SYMTAB` (e.g. `0x01` for `N_UNDF | N_EXT`).
    pub(super) symbols: &'a [(&'a str, u8)],
    /// Null-terminated entries placed in `__TEXT,__objc_methname`.
    pub(super) objc_methnames: &'a [&'a str],
    /// Null-terminated entries placed in `__TEXT,__cstring`.
    pub(super) cstrings: &'a [&'a str],
    /// Symbol names encoded into an `LC_DYLD_CHAINED_FIXUPS` (`DYLD_CHAINED_IMPORT`) table.
    pub(super) chained_imports: &'a [&'a str],
}

fn encode_nul_strings(entries: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for s in entries {
        out.extend_from_slice(s.as_bytes());
        out.push(0);
    }
    out
}

/// Build a valid, signable arm64 (or custom arch) 64-bit Mach-O binary containing real
/// `LC_SEGMENT_64` (`__TEXT` with optional `__objc_methname` & `__cstring` sections, `__LINKEDIT`),
/// `LC_BUILD_VERSION`, optional `LC_SYMTAB`, and optional `LC_DYLD_CHAINED_FIXUPS`.
pub(super) fn build_synthetic_macho64(spec: &SyntheticMachoSpec<'_>) -> Vec<u8> {
    let cputype = if spec.cputype == 0 {
        0x0100_000Cu32 // CPU_TYPE_ARM64
    } else {
        spec.cputype
    };
    let filetype = if spec.filetype == 0 { 2 } else { spec.filetype };

    let meth_bytes = encode_nul_strings(spec.objc_methnames);
    let cstr_bytes = encode_nul_strings(spec.cstrings);

    let mut text_sects: Vec<(&[u8], Vec<u8>)> = Vec::new();
    if !meth_bytes.is_empty() {
        text_sects.push((b"__objc_methname", meth_bytes));
    }
    if !cstr_bytes.is_empty() {
        text_sects.push((b"__cstring", cstr_bytes));
    }

    let text_cmdsize = 72usize + text_sects.len() * 80;
    let linkedit_cmdsize = 72usize;
    let bv_cmdsize = 24usize;
    let has_symtab = !spec.symbols.is_empty();
    let symtab_cmdsize = if has_symtab { 24usize } else { 0usize };
    let has_chained = !spec.chained_imports.is_empty();
    let chained_cmdsize = if has_chained { 16usize } else { 0usize };

    let ncmds: u32 = 3 + u32::from(has_symtab) + u32::from(has_chained);
    let sizeofcmds: usize =
        text_cmdsize + linkedit_cmdsize + bv_cmdsize + symtab_cmdsize + chained_cmdsize;

    let mut macho = vec![0u8; 0x8000];

    // mach_header_64 (32 bytes)
    macho[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
    macho[4..8].copy_from_slice(&cputype.to_le_bytes());
    macho[8..12].copy_from_slice(&spec.cpusubtype.to_le_bytes());
    macho[12..16].copy_from_slice(&filetype.to_le_bytes());
    macho[16..20].copy_from_slice(&ncmds.to_le_bytes());
    macho[20..24].copy_from_slice(&(sizeofcmds as u32).to_le_bytes());
    macho[24..28].copy_from_slice(&0x0020_0085u32.to_le_bytes());

    let mut cmd_off = 32usize;

    // LC_SEGMENT_64 __TEXT
    macho[cmd_off..cmd_off + 4].copy_from_slice(&0x19u32.to_le_bytes());
    macho[cmd_off + 4..cmd_off + 8].copy_from_slice(&(text_cmdsize as u32).to_le_bytes());
    macho[cmd_off + 8..cmd_off + 14].copy_from_slice(b"__TEXT");
    macho[cmd_off + 24..cmd_off + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    macho[cmd_off + 32..cmd_off + 40].copy_from_slice(&0x4000u64.to_le_bytes());
    macho[cmd_off + 40..cmd_off + 48].copy_from_slice(&0u64.to_le_bytes());
    macho[cmd_off + 48..cmd_off + 56].copy_from_slice(&0x4000u64.to_le_bytes());
    macho[cmd_off + 56..cmd_off + 60].copy_from_slice(&5u32.to_le_bytes());
    macho[cmd_off + 60..cmd_off + 64].copy_from_slice(&5u32.to_le_bytes());
    macho[cmd_off + 64..cmd_off + 68].copy_from_slice(&(text_sects.len() as u32).to_le_bytes());

    let mut data_cursor = 0x1000usize;
    for (idx, (sectname, payload)) in text_sects.iter().enumerate() {
        let sp = cmd_off + 72 + idx * 80;
        let slen = sectname.len().min(16);
        macho[sp..sp + slen].copy_from_slice(&sectname[..slen]);
        macho[sp + 16..sp + 22].copy_from_slice(b"__TEXT");
        macho[sp + 32..sp + 40]
            .copy_from_slice(&(0x1_0000_0000u64 + data_cursor as u64).to_le_bytes());
        macho[sp + 40..sp + 48].copy_from_slice(&(payload.len() as u64).to_le_bytes());
        macho[sp + 48..sp + 52].copy_from_slice(&(data_cursor as u32).to_le_bytes());
        macho[data_cursor..data_cursor + payload.len()].copy_from_slice(payload);
        data_cursor = (data_cursor + payload.len() + 15) & !15;
    }
    cmd_off += text_cmdsize;

    // LC_SEGMENT_64 __LINKEDIT
    macho[cmd_off..cmd_off + 4].copy_from_slice(&0x19u32.to_le_bytes());
    macho[cmd_off + 4..cmd_off + 8].copy_from_slice(&72u32.to_le_bytes());
    macho[cmd_off + 8..cmd_off + 18].copy_from_slice(b"__LINKEDIT");
    macho[cmd_off + 24..cmd_off + 32].copy_from_slice(&0x1_0000_4000u64.to_le_bytes());
    macho[cmd_off + 32..cmd_off + 40].copy_from_slice(&0x4000u64.to_le_bytes());
    macho[cmd_off + 40..cmd_off + 48].copy_from_slice(&0x4000u64.to_le_bytes());
    macho[cmd_off + 48..cmd_off + 56].copy_from_slice(&0x4000u64.to_le_bytes());
    macho[cmd_off + 56..cmd_off + 60].copy_from_slice(&1u32.to_le_bytes());
    macho[cmd_off + 60..cmd_off + 64].copy_from_slice(&1u32.to_le_bytes());
    cmd_off += linkedit_cmdsize;

    // LC_BUILD_VERSION
    macho[cmd_off..cmd_off + 4].copy_from_slice(&0x32u32.to_le_bytes());
    macho[cmd_off + 4..cmd_off + 8].copy_from_slice(&24u32.to_le_bytes());
    macho[cmd_off + 8..cmd_off + 12].copy_from_slice(&PLATFORM_IOS.to_le_bytes());
    macho[cmd_off + 12..cmd_off + 16].copy_from_slice(&pack_apple_ver(18, 0, 0).to_le_bytes());
    macho[cmd_off + 16..cmd_off + 20].copy_from_slice(&pack_apple_ver(18, 5, 0).to_le_bytes());
    cmd_off += bv_cmdsize;

    let mut linkedit_cursor = 0x4000usize;

    if has_symtab {
        let symoff = linkedit_cursor;
        let nsyms = spec.symbols.len();
        let mut strtab = vec![0u8]; // index 0 is empty string
        let mut strx_list = Vec::with_capacity(nsyms);
        for &(name, _) in spec.symbols {
            let off = strtab.len() as u32;
            strtab.extend_from_slice(name.as_bytes());
            strtab.push(0);
            strx_list.push(off);
        }
        for (idx, (&(_, n_type), &n_strx)) in spec.symbols.iter().zip(strx_list.iter()).enumerate()
        {
            let p = symoff + idx * 16;
            macho[p..p + 4].copy_from_slice(&n_strx.to_le_bytes());
            macho[p + 4] = n_type;
            macho[p + 5] = if (n_type & 0x0e) == 0x0e { 1 } else { 0 };
        }
        let stroff = (symoff + nsyms * 16 + 7) & !7;
        macho[stroff..stroff + strtab.len()].copy_from_slice(&strtab);
        linkedit_cursor = (stroff + strtab.len() + 15) & !15;

        // LC_SYMTAB (cmd = 0x02, cmdsize = 24)
        macho[cmd_off..cmd_off + 4].copy_from_slice(&0x02u32.to_le_bytes());
        macho[cmd_off + 4..cmd_off + 8].copy_from_slice(&24u32.to_le_bytes());
        macho[cmd_off + 8..cmd_off + 12].copy_from_slice(&(symoff as u32).to_le_bytes());
        macho[cmd_off + 12..cmd_off + 16].copy_from_slice(&(nsyms as u32).to_le_bytes());
        macho[cmd_off + 16..cmd_off + 20].copy_from_slice(&(stroff as u32).to_le_bytes());
        macho[cmd_off + 20..cmd_off + 24].copy_from_slice(&(strtab.len() as u32).to_le_bytes());
        cmd_off += symtab_cmdsize;
    }

    if has_chained {
        let dataoff = linkedit_cursor;
        let imports_count = spec.chained_imports.len();
        let imports_offset = 28usize;
        let symbols_offset = imports_offset + imports_count * 4;
        let mut sym_pool = vec![0u8];
        let mut import_words = Vec::with_capacity(imports_count);
        for &name in spec.chained_imports {
            let name_off = sym_pool.len() as u32;
            sym_pool.extend_from_slice(name.as_bytes());
            sym_pool.push(0);
            // DYLD_CHAINED_IMPORT: lib_ordinal=1 (bits 0..8), weak=0 (bit 8), name_offset (bits 9..32)
            let word = (name_off << 9) | 1u32;
            import_words.push(word);
        }
        let mut payload = Vec::new();
        payload.extend_from_slice(&0u32.to_le_bytes()); // fixups_version = 0
        payload.extend_from_slice(&0u32.to_le_bytes()); // starts_offset
        payload.extend_from_slice(&(imports_offset as u32).to_le_bytes());
        payload.extend_from_slice(&(symbols_offset as u32).to_le_bytes());
        payload.extend_from_slice(&(imports_count as u32).to_le_bytes());
        payload.extend_from_slice(&1u32.to_le_bytes()); // DYLD_CHAINED_IMPORT
        payload.extend_from_slice(&0u32.to_le_bytes()); // symbols_format = 0 (uncompressed)
        for w in import_words {
            payload.extend_from_slice(&w.to_le_bytes());
        }
        payload.extend_from_slice(&sym_pool);
        macho[dataoff..dataoff + payload.len()].copy_from_slice(&payload);

        // LC_DYLD_CHAINED_FIXUPS (cmd = 0x8000_0034, cmdsize = 16)
        macho[cmd_off..cmd_off + 4].copy_from_slice(&0x8000_0034u32.to_le_bytes());
        macho[cmd_off + 4..cmd_off + 8].copy_from_slice(&16u32.to_le_bytes());
        macho[cmd_off + 8..cmd_off + 12].copy_from_slice(&(dataoff as u32).to_le_bytes());
        macho[cmd_off + 12..cmd_off + 16].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    }

    macho
}

fn build_fat32_macho(slices: &[(u32, u32, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0xCAFE_BABEu32.to_be_bytes());
    out.extend_from_slice(&(slices.len() as u32).to_be_bytes());
    let mut cur_off = 0x4000u32;
    let mut offsets = Vec::new();
    for &(cpu, sub, data) in slices {
        offsets.push(cur_off);
        out.extend_from_slice(&cpu.to_be_bytes());
        out.extend_from_slice(&sub.to_be_bytes());
        out.extend_from_slice(&cur_off.to_be_bytes());
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(&14u32.to_be_bytes());
        cur_off = ((cur_off + data.len() as u32) + 0x3FFF) & !0x3FFF;
    }
    for (&(_, _, data), &off) in slices.iter().zip(offsets.iter()) {
        out.resize(off as usize, 0);
        out.extend_from_slice(data);
    }
    out
}

fn build_fat64_macho(slices: &[(u32, u32, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0xCAFE_BABFu32.to_be_bytes());
    out.extend_from_slice(&(slices.len() as u32).to_be_bytes());
    let mut cur_off = 0x4000u64;
    let mut offsets = Vec::new();
    for &(cpu, sub, data) in slices {
        offsets.push(cur_off);
        out.extend_from_slice(&cpu.to_be_bytes());
        out.extend_from_slice(&sub.to_be_bytes());
        out.extend_from_slice(&cur_off.to_be_bytes());
        out.extend_from_slice(&(data.len() as u64).to_be_bytes());
        out.extend_from_slice(&14u32.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes()); // reserved
        cur_off = ((cur_off + data.len() as u64) + 0x3FFF) & !0x3FFF;
    }
    for (&(_, _, data), &off) in slices.iter().zip(offsets.iter()) {
        out.resize(off as usize, 0);
        out.extend_from_slice(data);
    }
    out
}

fn build_privacy_manifest_dict(entries: &[(&str, &[&str])]) -> plist::Dictionary {
    let mut root = plist::Dictionary::new();
    root.insert("NSPrivacyTracking".into(), plist::Value::Boolean(false));
    root.insert(
        "NSPrivacyTrackingDomains".into(),
        plist::Value::Array(Vec::new()),
    );
    root.insert(
        "NSPrivacyCollectedDataTypes".into(),
        plist::Value::Array(Vec::new()),
    );
    let api_entries: Vec<plist::Value> = entries
        .iter()
        .map(|(cat, reasons)| {
            let mut d = plist::Dictionary::new();
            d.insert(
                "NSPrivacyAccessedAPIType".into(),
                plist::Value::String((*cat).into()),
            );
            d.insert(
                "NSPrivacyAccessedAPITypeReasons".into(),
                plist::Value::Array(
                    reasons
                        .iter()
                        .map(|r| plist::Value::String((*r).into()))
                        .collect(),
                ),
            );
            plist::Value::Dictionary(d)
        })
        .collect();
    root.insert(
        "NSPrivacyAccessedAPITypes".into(),
        plist::Value::Array(api_entries),
    );
    root
}

fn write_exec_file(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

pub(super) fn make_unsigned_ios_app(parent: &Path, name: &str, binary_bytes: &[u8]) -> PathBuf {
    let app = parent.join(format!("{name}.app"));
    fs::create_dir_all(&app).unwrap();
    write_exec_file(&app.join(name), binary_bytes);

    // Valid 1024x1024 loose AppIcon PNG header so App Store icon check passes cleanly.
    let mut png = Vec::new();
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    png.extend_from_slice(&13u32.to_be_bytes());
    png.extend_from_slice(b"IHDR");
    png.extend_from_slice(&1024u32.to_be_bytes());
    png.extend_from_slice(&1024u32.to_be_bytes());
    png.extend_from_slice(&[8, 2, 0, 0, 0, 0, 0, 0, 0]);
    fs::write(app.join("AppIcon1024x1024.png"), &png).unwrap();

    let mut pl = plist::Dictionary::new();
    pl.insert(
        "CFBundleIdentifier".into(),
        plist::Value::String(format!("com.example.{}", name.to_ascii_lowercase())),
    );
    pl.insert(
        "CFBundleExecutable".into(),
        plist::Value::String(name.into()),
    );
    pl.insert(
        "CFBundleShortVersionString".into(),
        plist::Value::String("1.0.0".into()),
    );
    pl.insert("CFBundleVersion".into(), plist::Value::String("1".into()));
    pl.insert(
        "MinimumOSVersion".into(),
        plist::Value::String("18.0".into()),
    );
    pl.insert("DTXcode".into(), plist::Value::String("1640".into()));
    pl.insert("DTXcodeBuild".into(), plist::Value::String("16F6".into()));
    pl.insert(
        "DTSDKName".into(),
        plist::Value::String("iphoneos18.5".into()),
    );
    pl.insert("DTSDKBuild".into(), plist::Value::String("22F76".into()));
    pl.insert(
        "DTPlatformBuild".into(),
        plist::Value::String("22F76".into()),
    );
    pl.insert(
        "DTPlatformVersion".into(),
        plist::Value::String("18.5".into()),
    );
    plist::Value::Dictionary(pl)
        .write_xml_nosync(app.join("Info.plist"))
        .unwrap();
    write_fixture_profile(&app);

    app
}

fn make_signed_ios_app(parent: &Path, name: &str, binary_bytes: &[u8]) -> PathBuf {
    let app = make_unsigned_ios_app(parent, name, binary_bytes);
    resign_appstore_app(&app);
    app
}

/// Write a root `PrivacyInfo.xcprivacy` that declares no API use (the app's own manifest).
pub(super) fn write_empty_root_manifest(manifest_dir: &Path) {
    plist::Value::Dictionary(build_privacy_manifest_dict(&[]))
        .write_xml_nosync(manifest_dir.join("PrivacyInfo.xcprivacy"))
        .unwrap();
}

pub(super) fn resign_appstore_app(app: &Path) {
    let info_plist_path = if app.join("Contents/Info.plist").is_file() {
        app.join("Contents/Info.plist")
    } else {
        app.join("Info.plist")
    };
    let bid = plist::Value::from_file(&info_plist_path)
        .ok()
        .and_then(|v| {
            v.as_dictionary()
                .and_then(|d| d.get("CFBundleIdentifier"))
                .and_then(|v| v.as_string())
                .map(str::to_string)
        })
        .unwrap_or_else(|| "com.example.app".to_string());
    let mut ent = plist::Dictionary::new();
    ent.insert("get-task-allow".into(), plist::Value::Boolean(false));
    ent.insert("beta-reports-active".into(), plist::Value::Boolean(true));
    ent.insert(
        "com.apple.developer.team-identifier".into(),
        plist::Value::String("TEAM123456".into()),
    );
    ent.insert(
        "application-identifier".into(),
        plist::Value::String(format!("TEAM123456.{bid}")),
    );
    let mut ent_map = BTreeMap::new();
    ent_map.insert(app.to_path_buf(), ent);
    sign_app_tree_pure(app, "TEAM123456", &ent_map, &SigningMaterial::AdHoc).unwrap();
}

#[test]
fn privacy_clean_macho_and_non_undef_or_arbitrary_strings_have_zero_issues() {
    let td = tempfile::tempdir().unwrap();
    // Locally defined (`N_SECT | N_EXT = 0x0f`), debug STAB (`0x20`), and arbitrary cstrings
    // containing substrings like `_stat`, `NSUserDefaults`, `activeInputModes` must NEVER false-positive!
    let clean_bin = build_synthetic_macho64(&SyntheticMachoSpec {
        symbols: &[
            ("_main", 0x0f),
            ("_stat", 0x0f),               // locally defined N_SECT, not N_UNDF
            ("_mach_absolute_time", 0x20), // N_STAB debug entry, not N_UNDF
            ("_printf", 0x01),             // unrelated N_UNDF
        ],
        objc_methnames: &["viewDidLoad", "myCustomCreationDate", "status"],
        cstrings: &[
            "_stat",
            "stat",
            "NSUserDefaults",
            "activeInputModes",
            "systemUptime",
            "creationDate",
            "prefix_NSURLCreationDateKey_suffix",
        ],
        ..Default::default()
    });

    let hits = scan_macho_bytes_required_reason_apis(&clean_bin).unwrap();
    assert!(hits.is_empty(), "unexpected false-positive hits: {hits:?}");

    let app = make_signed_ios_app(td.path(), "CleanNoPrivacy", &clean_bin);
    write_empty_root_manifest(&app);
    resign_appstore_app(&app);
    let rep = preflight_artifact(&app, "app-store").unwrap();
    assert!(
        errors_beyond_adhoc_fixture(&rep).is_empty(),
        "clean app should pass app-store preflight: {:?}",
        rep.issues
    );
    assert!(
        !rep.issues
            .iter()
            .any(|i| i.code == "ITMS-91053" || i.code == "ITMS-91056"),
        "clean Mach-O must emit 0 privacy issues: {:?}",
        rep.issues
    );
}

#[test]
fn privacy_valid_xml_and_binary_manifests_satisfy_all_five_categories() {
    let td = tempfile::tempdir().unwrap();
    let bin = build_synthetic_macho64(&SyntheticMachoSpec {
        symbols: &[
            ("_OBJC_CLASS_$_NSUserDefaults", 0x01),
            ("_stat", 0x01),
            ("_stat$INODE64", 0x01),
            ("_mach_absolute_time", 0x01),
            ("_statfs", 0x01),
        ],
        objc_methnames: &["activeInputModes", "standardUserDefaults"],
        ..Default::default()
    });

    let detected = scan_macho_bytes_required_reason_apis(&bin).unwrap();
    assert_eq!(
        detected.len(),
        5,
        "expected all 5 categories, got: {detected:?}"
    );

    let manifest = build_privacy_manifest_dict(&[
        ("NSPrivacyAccessedAPICategoryUserDefaults", &["CA92.1"]),
        ("NSPrivacyAccessedAPICategoryFileTimestamp", &["C617.1"]),
        ("NSPrivacyAccessedAPICategorySystemBootTime", &["35F9.1"]),
        ("NSPrivacyAccessedAPICategoryDiskSpace", &["E174.1"]),
        ("NSPrivacyAccessedAPICategoryActiveKeyboards", &["54BD.1"]),
    ]);

    // 1. Valid XML PrivacyInfo.xcprivacy -> 0 privacy issues (both .app and .ipa)
    let app_xml = make_unsigned_ios_app(td.path(), "ValidXml", &bin);
    plist::Value::Dictionary(manifest.clone())
        .write_xml_nosync(app_xml.join("PrivacyInfo.xcprivacy"))
        .unwrap();
    resign_appstore_app(&app_xml);

    let rep_xml = preflight_artifact(&app_xml, "app-store").unwrap();
    assert!(
        errors_beyond_adhoc_fixture(&rep_xml).is_empty(),
        "valid XML manifest failed: {:?}",
        rep_xml.issues
    );
    assert!(
        issues_beyond_adhoc_fixture(&rep_xml).is_empty(),
        "expected 0 issues with valid XML manifest: {:?}",
        rep_xml.issues
    );

    // 2. Valid binary plist (`bplist00`) PrivacyInfo.xcprivacy -> 0 privacy issues
    let app_bin = make_unsigned_ios_app(td.path(), "ValidBplist", &bin);
    plist::Value::Dictionary(manifest)
        .write_binary_nosync(app_bin.join("PrivacyInfo.xcprivacy"))
        .unwrap();
    let raw_bplist = fs::read(app_bin.join("PrivacyInfo.xcprivacy")).unwrap();
    assert!(raw_bplist.starts_with(b"bplist00"));
    resign_appstore_app(&app_bin);

    let rep_bin = preflight_artifact(&app_bin, "app-store").unwrap();
    assert!(
        errors_beyond_adhoc_fixture(&rep_bin).is_empty(),
        "valid binary manifest failed: {:?}",
        rep_bin.issues
    );
    assert!(
        issues_beyond_adhoc_fixture(&rep_bin).is_empty(),
        "expected 0 issues with valid binary manifest: {:?}",
        rep_bin.issues
    );

    // 3. Valid `.ipa` packaging also passes cleanly (reuse already-signed `app_xml` tree)
    let stage = td.path().join("ipa_stage_ok");
    fs::create_dir_all(stage.join("Payload")).unwrap();
    fs::rename(&app_xml, stage.join("Payload/ValidXml.app")).unwrap();
    let ipa = td.path().join("ValidIpa.ipa");
    pack_directory_to_ipa_zip(&stage, &["Payload"], &ipa).unwrap();
    let rep_ipa = preflight_artifact(&ipa, "app-store").unwrap();
    assert!(
        issues_beyond_adhoc_fixture(&rep_ipa).is_empty(),
        "got: {:?}",
        rep_ipa.issues
    );
}

#[test]
fn privacy_missing_manifest_or_category_emits_itms_91053_with_method_severity_and_symbol_cap() {
    let td = tempfile::tempdir().unwrap();
    // 7 distinct FileTimestamp symbols to verify the 5-symbol cap (`+2 more`)
    let bin = build_synthetic_macho64(&SyntheticMachoSpec {
        symbols: &[
            ("_stat", 0x01),
            ("_fstat", 0x01),
            ("_fstatat", 0x01),
            ("_lstat", 0x01),
            ("_getattrlist", 0x01),
            ("_getattrlistbulk", 0x01),
            ("_fgetattrlist", 0x01),
            ("_OBJC_CLASS_$_NSUserDefaults", 0x01),
        ],
        ..Default::default()
    });

    // Case A: Missing PrivacyInfo.xcprivacy completely
    let app = make_signed_ios_app(td.path(), "MissingPrivacy", &bin);

    // AppStore -> ITMS-91053 Error
    let rep_as = preflight_artifact(&app, "app-store").unwrap();
    assert!(!rep_as.ok);
    let ft_err = rep_as
        .issues
        .iter()
        .find(|i| {
            i.code == "ITMS-91053"
                && i.message
                    .contains("NSPrivacyAccessedAPICategoryFileTimestamp")
        })
        .expect("expected ITMS-91053 for FileTimestamp");
    assert_eq!(ft_err.severity, "error");
    assert!(
        ft_err.message.contains("MissingPrivacy.app"),
        "{}",
        ft_err.message
    );
    assert!(
        ft_err.message.contains("binary 'MissingPrivacy'"),
        "{}",
        ft_err.message
    );
    assert!(ft_err.message.contains("(+2 more)"), "{}", ft_err.message);
    assert!(
        ft_err.message.contains("DDA9.1, C617.1, 3B52.1, 0A2A.1"),
        "{}",
        ft_err.message
    );

    let ud_err = rep_as
        .issues
        .iter()
        .find(|i| {
            i.code == "ITMS-91053"
                && i.message
                    .contains("NSPrivacyAccessedAPICategoryUserDefaults")
        })
        .expect("expected ITMS-91053 for UserDefaults");
    assert_eq!(ud_err.severity, "error");
    assert!(
        ud_err.message.contains("_OBJC_CLASS_$_NSUserDefaults"),
        "{}",
        ud_err.message
    );

    // Development / AdHoc / Enterprise -> ITMS-91053 Warning (non-blocking!)
    for method in ["development", "ad-hoc", "enterprise"] {
        let rep = preflight_artifact(&app, method).unwrap();
        assert!(
            errors_beyond_adhoc_fixture(&rep).is_empty(),
            "{method} preflight must stay non-blocking on ITMS-91053 warning: {:?}",
            rep.issues
        );
        let warns: Vec<_> = rep
            .issues
            .iter()
            .filter(|i| i.code == "ITMS-91053")
            .collect();
        assert_eq!(warns.len(), 2, "{method}: {warns:?}");
        assert!(
            warns.iter().all(|w| w.severity == "warning"),
            "{method}: expected warning severity, got: {warns:?}"
        );
    }

    // Case B: Manifest declares UserDefaults only -> FileTimestamp still fails with ITMS-91053
    let partial =
        build_privacy_manifest_dict(&[("NSPrivacyAccessedAPICategoryUserDefaults", &["CA92.1"])]);
    plist::Value::Dictionary(partial)
        .write_xml_nosync(app.join("PrivacyInfo.xcprivacy"))
        .unwrap();

    let rep_partial = preflight_artifact(&app, "app-store").unwrap();
    assert!(!rep_partial.ok);
    let partial_91053: Vec<_> = rep_partial
        .issues
        .iter()
        .filter(|i| i.code == "ITMS-91053")
        .collect();
    assert_eq!(partial_91053.len(), 1, "got: {partial_91053:?}");
    assert!(partial_91053[0]
        .message
        .contains("NSPrivacyAccessedAPICategoryFileTimestamp"));

    // Case C: Packaged `.ipa` also triggers ITMS-91053 Error under AppStore (reuse signed `app` with manifest removed)
    fs::remove_file(app.join("PrivacyInfo.xcprivacy")).unwrap();
    let stage = td.path().join("ipa_stage_missing");
    fs::create_dir_all(stage.join("Payload")).unwrap();
    fs::rename(&app, stage.join("Payload/MissingPrivacy.app")).unwrap();
    let ipa = td.path().join("MissingIpa.ipa");
    pack_directory_to_ipa_zip(&stage, &["Payload"], &ipa).unwrap();
    let rep_ipa = preflight_artifact(&ipa, "app-store").unwrap();
    assert!(!rep_ipa.ok);
    assert!(
        rep_ipa
            .issues
            .iter()
            .any(|i| i.code == "ITMS-91053" && i.severity == "error"),
        "expected ITMS-91053 error on .ipa: {:?}",
        rep_ipa.issues
    );
}

#[test]
fn privacy_invalid_reason_empty_reasons_and_malformed_plist_emit_itms_91056() {
    let td = tempfile::tempdir().unwrap();
    let clean_bin = build_synthetic_macho64(&SyntheticMachoSpec::default());

    // 1. Mismatched reason code (`CA92.1` belongs to UserDefaults, NOT FileTimestamp!)
    let app_mismatch = make_unsigned_ios_app(td.path(), "BadReason", &clean_bin);
    let bad_reason =
        build_privacy_manifest_dict(&[("NSPrivacyAccessedAPICategoryFileTimestamp", &["CA92.1"])]);
    plist::Value::Dictionary(bad_reason)
        .write_xml_nosync(app_mismatch.join("PrivacyInfo.xcprivacy"))
        .unwrap();
    resign_appstore_app(&app_mismatch);

    let rep_as = preflight_artifact(&app_mismatch, "app-store").unwrap();
    assert!(!rep_as.ok);
    let iss = rep_as
        .issues
        .iter()
        .find(|i| i.code == "ITMS-91056")
        .expect("expected ITMS-91056 for mismatched reason code");
    assert_eq!(iss.severity, "error");
    assert!(iss.message.contains("CA92.1"), "{}", iss.message);
    assert!(
        iss.message
            .contains("NSPrivacyAccessedAPICategoryFileTimestamp"),
        "{}",
        iss.message
    );
    assert!(iss.message.contains("DDA9.1"), "{}", iss.message);

    // Same manifest under Development -> Warning (non-blocking)
    let rep_dev = preflight_artifact(&app_mismatch, "development").unwrap();
    assert!(
        errors_beyond_adhoc_fixture(&rep_dev).is_empty(),
        "development should warn, not fail: {:?}",
        rep_dev.issues
    );
    assert!(rep_dev
        .issues
        .iter()
        .any(|i| i.code == "ITMS-91056" && i.severity == "warning"));

    // 2. Empty NSPrivacyAccessedAPITypeReasons array -> ITMS-91056
    let empty_reasons =
        build_privacy_manifest_dict(&[("NSPrivacyAccessedAPICategoryDiskSpace", &[])]);
    plist::Value::Dictionary(empty_reasons)
        .write_xml_nosync(app_mismatch.join("PrivacyInfo.xcprivacy"))
        .unwrap();
    let rep_empty = preflight_artifact(&app_mismatch, "app-store").unwrap();
    assert!(
        rep_empty.issues.iter().any(|i| i.code == "ITMS-91056"
            && i.severity == "error"
            && i.message.contains("must not be empty")),
        "got: {:?}",
        rep_empty.issues
    );

    // 3. Unknown category -> ITMS-91056
    let unknown_cat =
        build_privacy_manifest_dict(&[("NSPrivacyAccessedAPICategoryFakeStuff", &["CA92.1"])]);
    plist::Value::Dictionary(unknown_cat)
        .write_xml_nosync(app_mismatch.join("PrivacyInfo.xcprivacy"))
        .unwrap();
    let rep_unk = preflight_artifact(&app_mismatch, "app-store").unwrap();
    assert!(
        rep_unk.issues.iter().any(|i| i.code == "ITMS-91056"
            && i.message.contains("NSPrivacyAccessedAPICategoryFakeStuff")),
        "got: {:?}",
        rep_unk.issues
    );

    // 4. Malformed XML plist & non-dictionary root -> ITMS-91056
    let app_malformed = app_mismatch;
    fs::write(
        app_malformed.join("PrivacyInfo.xcprivacy"),
        b"<<<not-valid-plist",
    )
    .unwrap();
    let rep_mal = preflight_artifact(&app_malformed, "app-store").unwrap();
    assert!(
        rep_mal
            .issues
            .iter()
            .any(|i| i.code == "ITMS-91056" && i.severity == "error"),
        "expected ITMS-91056 for malformed XML: {:?}",
        rep_mal.issues
    );

    plist::Value::Array(vec![plist::Value::String("wrong-root".into())])
        .write_xml_nosync(app_malformed.join("PrivacyInfo.xcprivacy"))
        .unwrap();
    let rep_arr = preflight_artifact(&app_malformed, "app-store").unwrap();
    assert!(
        rep_arr.issues.iter().any(|i| i.code == "ITMS-91056"
            && i.message.contains("root plist value must be a dictionary")),
        "expected ITMS-91056 for array root: {:?}",
        rep_arr.issues
    );

    // 5. Empty manifest file & plain garbage ASCII -> ITMS-91056
    fs::write(app_malformed.join("PrivacyInfo.xcprivacy"), b"").unwrap();
    let empty_issues = audit_app_privacy_manifests(&app_malformed, ExportMethod::AppStore);
    assert!(
        empty_issues
            .iter()
            .any(|i| i.code == "ITMS-91056" && i.message.contains("empty")),
        "expected ITMS-91056 for empty manifest: {empty_issues:?}"
    );
    fs::write(
        app_malformed.join("PrivacyInfo.xcprivacy"),
        b"corrupted-after-signing",
    )
    .unwrap();
    let garbage_issues = audit_app_privacy_manifests(&app_malformed, ExportMethod::AppStore);
    assert!(
        garbage_issues
            .iter()
            .any(|i| i.code == "ITMS-91056" && i.severity == "error"),
        "expected ITMS-91056 for garbage manifest: {garbage_issues:?}"
    );

    // 6. Missing NSPrivacyAccessedAPITypeReasons key & non-string reason entry -> ITMS-91056
    let mut missing_reasons_entry = plist::Dictionary::new();
    missing_reasons_entry.insert(
        "NSPrivacyAccessedAPIType".into(),
        plist::Value::String("NSPrivacyAccessedAPICategoryUserDefaults".into()),
    );
    let mut non_string_reason_entry = plist::Dictionary::new();
    non_string_reason_entry.insert(
        "NSPrivacyAccessedAPIType".into(),
        plist::Value::String("NSPrivacyAccessedAPICategorySystemBootTime".into()),
    );
    non_string_reason_entry.insert(
        "NSPrivacyAccessedAPITypeReasons".into(),
        plist::Value::Array(vec![plist::Value::Integer(42.into())]),
    );
    let mut bad_schema = plist::Dictionary::new();
    bad_schema.insert(
        "NSPrivacyAccessedAPITypes".into(),
        plist::Value::Array(vec![
            plist::Value::Dictionary(missing_reasons_entry),
            plist::Value::Dictionary(non_string_reason_entry),
        ]),
    );
    plist::Value::Dictionary(bad_schema)
        .write_xml_nosync(app_malformed.join("PrivacyInfo.xcprivacy"))
        .unwrap();
    let schema_issues = audit_app_privacy_manifests(&app_malformed, ExportMethod::AppStore);
    assert!(
        schema_issues.iter().any(|i| {
            i.code == "ITMS-91056"
                && i.message
                    .contains("missing NSPrivacyAccessedAPITypeReasons")
        }),
        "expected ITMS-91056 for missing reasons key: {schema_issues:?}"
    );
    assert!(
        schema_issues
            .iter()
            .any(|i| i.code == "ITMS-91056" && i.message.contains("non-string entry")),
        "expected ITMS-91056 for non-string reason: {schema_issues:?}"
    );
}

#[test]
fn privacy_embedded_framework_and_appex_are_audited_independently_and_resource_bundles_resolve() {
    let td = tempfile::tempdir().unwrap();
    let app_bin = build_synthetic_macho64(&SyntheticMachoSpec {
        symbols: &[("_OBJC_CLASS_$_NSUserDefaults", 0x01)],
        ..Default::default()
    });
    let app = make_signed_ios_app(td.path(), "HostApp", &app_bin);

    // Root .app declares BOTH UserDefaults AND SystemBootTime
    let root_manifest = build_privacy_manifest_dict(&[
        ("NSPrivacyAccessedAPICategoryUserDefaults", &["CA92.1"]),
        ("NSPrivacyAccessedAPICategorySystemBootTime", &["35F9.1"]),
        ("NSPrivacyAccessedAPICategoryActiveKeyboards", &["54BD.1"]),
    ]);
    plist::Value::Dictionary(root_manifest)
        .write_xml_nosync(app.join("PrivacyInfo.xcprivacy"))
        .unwrap();

    // Embedded Frameworks/ThirdPartySDK.framework calls _mach_absolute_time WITHOUT its own PrivacyInfo.xcprivacy
    let fw_dir = app.join("Frameworks/ThirdPartySDK.framework");
    fs::create_dir_all(&fw_dir).unwrap();
    let fw_bin = build_synthetic_macho64(&SyntheticMachoSpec {
        filetype: 6, // MH_DYLIB
        symbols: &[("_mach_absolute_time", 0x01)],
        ..Default::default()
    });
    write_exec_file(&fw_dir.join("ThirdPartySDK"), &fw_bin);
    let mut fw_pl = plist::Dictionary::new();
    fw_pl.insert(
        "CFBundleIdentifier".into(),
        plist::Value::String("com.vendor.thirdpartysdk".into()),
    );
    fw_pl.insert(
        "CFBundleExecutable".into(),
        plist::Value::String("ThirdPartySDK".into()),
    );
    plist::Value::Dictionary(fw_pl)
        .write_xml_nosync(fw_dir.join("Info.plist"))
        .unwrap();

    // Embedded PlugIns/ShareExt.appex calls activeInputModes WITHOUT its own PrivacyInfo.xcprivacy
    let ext_dir = app.join("PlugIns/ShareExt.appex");
    fs::create_dir_all(&ext_dir).unwrap();
    let ext_bin = build_synthetic_macho64(&SyntheticMachoSpec {
        objc_methnames: &["activeInputModes"],
        ..Default::default()
    });
    write_exec_file(&ext_dir.join("ShareExt"), &ext_bin);
    let mut ext_pl = plist::Dictionary::new();
    ext_pl.insert(
        "CFBundleIdentifier".into(),
        plist::Value::String("com.example.hostapp.shareext".into()),
    );
    ext_pl.insert(
        "CFBundleExecutable".into(),
        plist::Value::String("ShareExt".into()),
    );
    ext_pl.insert(
        "MinimumOSVersion".into(),
        plist::Value::String("18.0".into()),
    );
    plist::Value::Dictionary(ext_pl)
        .write_xml_nosync(ext_dir.join("Info.plist"))
        .unwrap();

    resign_appstore_app(&app);

    let rep = preflight_artifact(&app, "app-store").unwrap();
    assert!(!rep.ok);

    // Must pinpoint Frameworks/ThirdPartySDK.framework even though HostApp.app declared SystemBootTime!
    let fw_issue = rep
        .issues
        .iter()
        .find(|i| {
            i.code == "ITMS-91053"
                && i.message.contains("Frameworks/ThirdPartySDK.framework")
                && i.message
                    .contains("NSPrivacyAccessedAPICategorySystemBootTime")
                && i.message.contains("_mach_absolute_time")
        })
        .unwrap_or_else(|| {
            panic!(
                "expected ITMS-91053 pinpointing Frameworks/ThirdPartySDK.framework, got: {:?}",
                rep.issues
            )
        });
    assert_eq!(fw_issue.severity, "error");

    // Must pinpoint PlugIns/ShareExt.appex even though HostApp.app declared ActiveKeyboards!
    let ext_issue = rep
        .issues
        .iter()
        .find(|i| {
            i.code == "ITMS-91053"
                && i.message.contains("PlugIns/ShareExt.appex")
                && i.message
                    .contains("NSPrivacyAccessedAPICategoryActiveKeyboards")
                && i.message.contains("activeInputModes")
        })
        .unwrap_or_else(|| {
            panic!(
                "expected ITMS-91053 pinpointing PlugIns/ShareExt.appex, got: {:?}",
                rep.issues
            )
        });
    assert_eq!(ext_issue.severity, "error");

    // Now supply ThirdPartySDK.framework's manifest via a nested resource `.bundle` and ShareExt's directly!
    let sdk_res_bundle = fw_dir.join("ThirdPartySDK_Privacy.bundle");
    fs::create_dir_all(&sdk_res_bundle).unwrap();
    plist::Value::Dictionary(build_privacy_manifest_dict(&[(
        "NSPrivacyAccessedAPICategorySystemBootTime",
        &["35F9.1"],
    )]))
    .write_xml_nosync(sdk_res_bundle.join("PrivacyInfo.xcprivacy"))
    .unwrap();

    plist::Value::Dictionary(build_privacy_manifest_dict(&[(
        "NSPrivacyAccessedAPICategoryActiveKeyboards",
        &["54BD.1"],
    )]))
    .write_xml_nosync(ext_dir.join("PrivacyInfo.xcprivacy"))
    .unwrap();

    // Also test macOS-style `Resources/PrivacyInfo.xcprivacy` inside a second framework
    let mac_fw = app.join("Frameworks/VersionedKit.framework");
    fs::create_dir_all(mac_fw.join("Resources")).unwrap();
    let mac_fw_bin = build_synthetic_macho64(&SyntheticMachoSpec {
        filetype: 6,
        symbols: &[("_statfs", 0x01)],
        ..Default::default()
    });
    write_exec_file(&mac_fw.join("VersionedKit"), &mac_fw_bin);
    plist::Value::Dictionary(build_privacy_manifest_dict(&[(
        "NSPrivacyAccessedAPICategoryDiskSpace",
        &["85F4.1"],
    )]))
    .write_xml_nosync(mac_fw.join("Resources/PrivacyInfo.xcprivacy"))
    .unwrap();

    let privacy_issues = audit_app_privacy_manifests(&app, ExportMethod::AppStore);
    assert!(
        privacy_issues.is_empty(),
        "expected 0 privacy issues once every nested bundle declares its own manifest: {privacy_issues:?}"
    );
}

#[test]
fn privacy_scans_fat32_fat64_chained_fixups_and_cstring_constants() {
    let clean_slice = build_synthetic_macho64(&SyntheticMachoSpec {
        cputype: 0x0100_000C,
        cpusubtype: 0,
        ..Default::default()
    });
    let dirty_slice = build_synthetic_macho64(&SyntheticMachoSpec {
        cputype: 0x0100_000C,
        cpusubtype: 2, // arm64e
        objc_methnames: &["systemUptime", "fileCreationDate"],
        cstrings: &["NSURLVolumeTotalCapacityKey"],
        chained_imports: &["_OBJC_CLASS_$_NSUserDefaults"],
        ..Default::default()
    });

    // FAT32 with clean slice 0 + dirty slice 1
    let fat32 = build_fat32_macho(&[
        (0x0100_000C, 0, &clean_slice),
        (0x0100_000C, 2, &dirty_slice),
    ]);
    let hits32 = scan_macho_bytes_required_reason_apis(&fat32).unwrap();
    assert!(hits32.contains_key(&PrivacyApiCategory::SystemBootTime));
    assert!(hits32.contains_key(&PrivacyApiCategory::FileTimestamp));
    assert!(hits32.contains_key(&PrivacyApiCategory::DiskSpace));
    assert!(hits32.contains_key(&PrivacyApiCategory::UserDefaults));

    // FAT64 with clean slice 0 + dirty slice 1
    let fat64 = build_fat64_macho(&[
        (0x0100_000C, 0, &clean_slice),
        (0x0100_000C, 2, &dirty_slice),
    ]);
    let hits64 = scan_macho_bytes_required_reason_apis(&fat64).unwrap();
    assert_eq!(hits32, hits64);
}

#[test]
fn privacy_malformed_and_truncated_macho_handled_safely_with_zero_panics() {
    // 1. Empty / short buffers
    assert!(scan_macho_bytes_required_reason_apis(&[]).is_err());
    assert!(scan_macho_bytes_required_reason_apis(&[0xCF, 0xFA, 0xED, 0xFE, 0x0C, 0x00]).is_err());

    // 2. Truncated 64-bit Mach-O with huge sizeofcmds
    let mut bad_cmds = vec![0u8; 64];
    bad_cmds[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
    bad_cmds[16..20].copy_from_slice(&10u32.to_le_bytes());
    bad_cmds[20..24].copy_from_slice(&0xFFFF_FFF0u32.to_le_bytes());
    assert!(scan_macho_bytes_required_reason_apis(&bad_cmds).is_err());

    // 3. Out-of-bounds LC_SYMTAB symoff / n_strx
    let mut bad_symtab = build_synthetic_macho64(&SyntheticMachoSpec {
        symbols: &[("_stat", 0x01)],
        ..Default::default()
    });
    // Corrupt LC_SYMTAB nsyms to 0x7FFF_FFFF
    let symtab_pos = 32 + 72 + 72 + 24;
    bad_symtab[symtab_pos + 12..symtab_pos + 16].copy_from_slice(&0x7FFF_FFFFu32.to_le_bytes());
    assert!(scan_macho_bytes_required_reason_apis(&bad_symtab).is_err());

    // 4. Corrupt FAT32 header with out-of-bounds slice and nfat = 0
    let mut bad_fat = vec![0u8; 64];
    bad_fat[0..4].copy_from_slice(&0xCAFE_BABEu32.to_be_bytes());
    bad_fat[4..8].copy_from_slice(&1u32.to_be_bytes());
    bad_fat[16..20].copy_from_slice(&0x9999_0000u32.to_be_bytes()); // offset
    bad_fat[20..24].copy_from_slice(&0x4000u32.to_be_bytes()); // size
    assert!(scan_macho_bytes_required_reason_apis(&bad_fat).is_err());

    bad_fat[4..8].copy_from_slice(&0u32.to_be_bytes()); // nfat = 0
    assert!(scan_macho_bytes_required_reason_apis(&bad_fat).is_err());

    // 5. Corrupt FAT64 header
    let mut bad_fat64 = vec![0u8; 64];
    bad_fat64[0..4].copy_from_slice(&0xCAFE_BABFu32.to_be_bytes());
    bad_fat64[4..8].copy_from_slice(&2u32.to_be_bytes());
    assert!(scan_macho_bytes_required_reason_apis(&bad_fat64).is_err());

    // 6. Bundle containing a truncated Mach-O binary does not panic during audit_app_privacy_manifests
    let td = tempfile::tempdir().unwrap();
    let app = td.path().join("TruncBin.app");
    fs::create_dir_all(&app).unwrap();
    fs::write(app.join("TruncBin"), &bad_cmds).unwrap();
    write_empty_root_manifest(&app);
    let issues = audit_app_privacy_manifests(&app, ExportMethod::AppStore);
    assert!(
        issues.is_empty(),
        "truncated binary should not panic or emit false ITMS-91053: {issues:?}"
    );
}

#[cfg(unix)]
#[test]
fn privacy_macos_versioned_framework_resolution_and_root_manifest_covers_app_binary() {
    use std::os::unix::fs::symlink;

    let td = tempfile::tempdir().unwrap();
    let app = td.path().join("MacHost.app");
    let contents = app.join("Contents");
    fs::create_dir_all(contents.join("MacOS")).unwrap();
    fs::create_dir_all(contents.join("Resources")).unwrap();

    // Root macOS app calls NSUserDefaults, declared in its root manifest. A nested resource-only
    // SDK `.bundle` declares it too; that manifest is validated but does not count for the app.
    let app_bin = build_synthetic_macho64(&SyntheticMachoSpec {
        symbols: &[("_OBJC_CLASS_$_NSUserDefaults", 0x01)],
        ..Default::default()
    });
    write_exec_file(&contents.join("MacOS/MacHost"), &app_bin);

    let res_bundle = contents.join("Resources/StaticSDK_Privacy.bundle");
    fs::create_dir_all(&res_bundle).unwrap();
    plist::Value::Dictionary(build_privacy_manifest_dict(&[(
        "NSPrivacyAccessedAPICategoryUserDefaults",
        &["CA92.1"],
    )]))
    .write_xml_nosync(res_bundle.join("PrivacyInfo.xcprivacy"))
    .unwrap();
    plist::Value::Dictionary(build_privacy_manifest_dict(&[(
        "NSPrivacyAccessedAPICategoryUserDefaults",
        &["CA92.1"],
    )]))
    .write_xml_nosync(contents.join("Resources/PrivacyInfo.xcprivacy"))
    .unwrap();

    // Versioned macOS framework with standard symlinks (`Versions/Current -> A`, `Resources -> ...`)
    let fw = contents.join("Frameworks/VersionedSDK.framework");
    fs::create_dir_all(fw.join("Versions/A/Resources")).unwrap();
    let fw_bin = build_synthetic_macho64(&SyntheticMachoSpec {
        filetype: 6,
        symbols: &[("_mach_absolute_time", 0x01)],
        ..Default::default()
    });
    write_exec_file(&fw.join("Versions/A/VersionedSDK"), &fw_bin);
    symlink("A", fw.join("Versions/Current")).unwrap();
    symlink("Versions/Current/VersionedSDK", fw.join("VersionedSDK")).unwrap();
    symlink("Versions/Current/Resources", fw.join("Resources")).unwrap();

    // Without framework's PrivacyInfo.xcprivacy -> ITMS-91053 warning (macOS bundle!) pinpointing
    // Contents/Frameworks/VersionedSDK.framework
    let before = audit_app_privacy_manifests(&app, ExportMethod::AppStore);
    assert_eq!(
        before.len(),
        1,
        "expected 1 issue for VersionedSDK, got: {before:?}"
    );
    assert_eq!(before[0].code, "ITMS-91053");
    assert_eq!(before[0].severity, "warning");
    assert!(before[0]
        .message
        .contains("Contents/Frameworks/VersionedSDK.framework"));
    assert!(before[0].message.contains("_mach_absolute_time"));

    // Adding Versions/A/Resources/PrivacyInfo.xcprivacy satisfies the versioned framework cleanly
    plist::Value::Dictionary(build_privacy_manifest_dict(&[(
        "NSPrivacyAccessedAPICategorySystemBootTime",
        &["35F9.1"],
    )]))
    .write_xml_nosync(fw.join("Versions/A/Resources/PrivacyInfo.xcprivacy"))
    .unwrap();
    let after = audit_app_privacy_manifests(&app, ExportMethod::AppStore);
    assert!(
        after.is_empty(),
        "expected 0 issues once versioned framework provides PrivacyInfo.xcprivacy: {after:?}"
    );
}

#[test]
fn privacy_ignores_bare_creation_modification_selectors_and_clock_gettime_and_distinguishes_macos_vs_ios_severity(
) {
    let td = tempfile::tempdir().unwrap();

    // 1. Bare `creationDate` / `modificationDate` ObjC selectors (PHAsset/CKRecord/EKCalendarItem)
    //    and `_clock_gettime_nsec_np` must NOT trigger false-positive required-reason API hits.
    let fp_free_bin = build_synthetic_macho64(&SyntheticMachoSpec {
        symbols: &[("_clock_gettime_nsec_np", 0x01)],
        objc_methnames: &["creationDate", "modificationDate"],
        ..Default::default()
    });
    let hits = scan_macho_bytes_required_reason_apis(&fp_free_bin).unwrap();
    assert!(
        hits.is_empty(),
        "bare creationDate/modificationDate and _clock_gettime_nsec_np must produce 0 hits, got: {hits:?}"
    );

    let ios_clean_app = make_signed_ios_app(td.path(), "NoFalsePositives", &fp_free_bin);
    write_empty_root_manifest(&ios_clean_app);
    resign_appstore_app(&ios_clean_app);
    let rep_clean = preflight_artifact(&ios_clean_app, "app-store").unwrap();
    assert!(
        errors_beyond_adhoc_fixture(&rep_clean).is_empty(),
        "app with bare creationDate/modificationDate and _clock_gettime_nsec_np must pass AppStore preflight: {:?}",
        rep_clean.issues
    );
    assert!(
        !rep_clean
            .issues
            .iter()
            .any(|i| i.code == "ITMS-91053" || i.code == "ITMS-91056"),
        "expected 0 privacy issues, got: {:?}",
        rep_clean.issues
    );

    // Unambiguous `fileCreationDate` / `fileModificationDate` selectors STILL trigger FileTimestamp.
    let real_ft_bin = build_synthetic_macho64(&SyntheticMachoSpec {
        objc_methnames: &["fileCreationDate", "fileModificationDate"],
        ..Default::default()
    });
    let ft_hits = scan_macho_bytes_required_reason_apis(&real_ft_bin).unwrap();
    assert!(ft_hits.contains_key(&PrivacyApiCategory::FileTimestamp));

    // 2. macOS AppStore bundle (`Contents/MacOS`) -> "warning"; iOS AppStore bundle -> "error".
    let boot_bin = build_synthetic_macho64(&SyntheticMachoSpec {
        symbols: &[("_mach_absolute_time", 0x01)],
        ..Default::default()
    });
    let ios_app = make_signed_ios_app(td.path(), "IosBootApi", &boot_bin);
    let ios_issues = audit_app_privacy_manifests(&ios_app, ExportMethod::AppStore);
    assert_eq!(ios_issues.len(), 1, "got: {ios_issues:?}");
    assert_eq!(ios_issues[0].code, "ITMS-91053");
    assert_eq!(ios_issues[0].severity, "error");

    let mac_app = td.path().join("MacBootApi.app");
    fs::create_dir_all(mac_app.join("Contents/MacOS")).unwrap();
    write_exec_file(&mac_app.join("Contents/MacOS/MacBootApi"), &boot_bin);
    let mac_issues = audit_app_privacy_manifests(&mac_app, ExportMethod::AppStore);
    assert_eq!(mac_issues.len(), 1, "got: {mac_issues:?}");
    assert_eq!(mac_issues[0].code, "ITMS-91053");
    assert_eq!(mac_issues[0].severity, "warning");
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn privacy_real_clang_arm64_binary_detects_exact_required_reason_apis_with_zero_false_positives() {
    use std::process::Command;

    let td = tempfile::tempdir().unwrap();
    let clean_c = td.path().join("clean.c");
    fs::write(&clean_c, "int main(void) { return 0; }\n").unwrap();
    let clean_out = td.path().join("clean_bin");
    let st_clean = Command::new("/usr/bin/xcrun")
        .args(["clang", "-arch", "arm64"])
        .arg(&clean_c)
        .arg("-o")
        .arg(&clean_out)
        .output()
        .expect("xcrun clang must exist on macOS");
    assert!(
        st_clean.status.success(),
        "{}",
        String::from_utf8_lossy(&st_clean.stderr)
    );
    let clean_hits = scan_macho_file_required_reason_apis(&clean_out).unwrap();
    assert!(
        clean_hits.is_empty(),
        "clean clang binary had false positives: {clean_hits:?}"
    );

    let apis_m = td.path().join("apis.m");
    fs::write(
        &apis_m,
        r#"#import <Foundation/Foundation.h>
#import <sys/stat.h>
#import <sys/mount.h>
#import <mach/mach_time.h>

int main(void) {
    struct stat st;
    stat("/tmp", &st);
    struct statfs sfs;
    statfs("/", &sfs);
    uint64_t t = mach_absolute_time();
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    NSTimeInterval up = [[NSProcessInfo processInfo] systemUptime];
    NSString *k1 = NSURLCreationDateKey;
    NSString *k2 = NSURLVolumeAvailableCapacityKey;
    return (int)(t + (uint64_t)up + (ud != nil) + (k1 != nil) + (k2 != nil));
}
"#,
    )
    .unwrap();
    let apis_out = td.path().join("apis_bin");
    let st_apis = Command::new("/usr/bin/xcrun")
        .args([
            "clang",
            "-arch",
            "arm64",
            "-fobjc-arc",
            "-framework",
            "Foundation",
        ])
        .arg(&apis_m)
        .arg("-o")
        .arg(&apis_out)
        .output()
        .expect("xcrun clang must exist on macOS");
    assert!(
        st_apis.status.success(),
        "{}",
        String::from_utf8_lossy(&st_apis.stderr)
    );
    let api_hits = scan_macho_file_required_reason_apis(&apis_out).unwrap();
    assert!(
        api_hits.contains_key(&PrivacyApiCategory::FileTimestamp),
        "{api_hits:?}"
    );
    assert!(
        api_hits.contains_key(&PrivacyApiCategory::SystemBootTime),
        "{api_hits:?}"
    );
    assert!(
        api_hits.contains_key(&PrivacyApiCategory::DiskSpace),
        "{api_hits:?}"
    );
    assert!(
        api_hits.contains_key(&PrivacyApiCategory::UserDefaults),
        "{api_hits:?}"
    );
}

#[test]
fn root_privacy_manifest_absence_is_an_app_store_warning_for_ios_and_macos_layouts() {
    let td = tempfile::tempdir().unwrap();
    let clean_bin = build_synthetic_macho64(&SyntheticMachoSpec {
        symbols: &[("_printf", 0x01)],
        ..Default::default()
    });

    // iOS: no root manifest, only one inside a bundled SDK resource bundle.
    let app = make_unsigned_ios_app(td.path(), "NoRootManifest", &clean_bin);
    let sdk_bundle = app.join("SDK_Privacy.bundle");
    fs::create_dir_all(&sdk_bundle).unwrap();
    write_empty_root_manifest(&sdk_bundle);
    let root_notice = |issues: &[PreflightIssue]| {
        issues
            .iter()
            .filter(|i| {
                i.message
                    .starts_with("Root PrivacyInfo.xcprivacy manifest absent")
            })
            .cloned()
            .collect::<Vec<_>>()
    };
    let found = root_notice(&audit_app_privacy_manifests(&app, ExportMethod::AppStore));
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].code, "ITMS-91053");
    assert_eq!(found[0].severity, "warning");
    assert!(found[0].message.contains("'NoRootManifest.app'"));
    assert!(found[0]
        .message
        .contains("expected at 'PrivacyInfo.xcprivacy'"));

    // Only App Store distribution is checked.
    assert!(root_notice(&audit_app_privacy_manifests(
        &app,
        ExportMethod::Development
    ))
    .is_empty());

    // Adding the root manifest clears it.
    write_empty_root_manifest(&app);
    assert!(root_notice(&audit_app_privacy_manifests(&app, ExportMethod::AppStore)).is_empty());

    // macOS layout expects Contents/Resources/PrivacyInfo.xcprivacy.
    let mac = td.path().join("MacNoManifest.app");
    fs::create_dir_all(mac.join("Contents/MacOS")).unwrap();
    fs::create_dir_all(mac.join("Contents/Resources")).unwrap();
    write_exec_file(&mac.join("Contents/MacOS/MacNoManifest"), &clean_bin);
    let found = root_notice(&audit_app_privacy_manifests(&mac, ExportMethod::AppStore));
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0]
        .message
        .contains("expected at 'Contents/Resources/PrivacyInfo.xcprivacy'"));
    write_empty_root_manifest(&mac.join("Contents/Resources"));
    assert!(root_notice(&audit_app_privacy_manifests(&mac, ExportMethod::AppStore)).is_empty());
}

#[test]
fn app_binary_required_reason_api_error_when_undeclared_warning_when_sdk_only() {
    let td = tempfile::tempdir().unwrap();
    let app_bin = build_synthetic_macho64(&SyntheticMachoSpec {
        symbols: &[("_OBJC_CLASS_$_NSUserDefaults", 0x01)],
        ..Default::default()
    });
    let app = make_unsigned_ios_app(td.path(), "RootRule", &app_bin);
    let sdk_bundle = app.join("SomeSDK_SomeSDK.bundle");
    fs::create_dir_all(&sdk_bundle).unwrap();
    let declare_user_defaults = |dir: &Path| {
        plist::Value::Dictionary(build_privacy_manifest_dict(&[(
            "NSPrivacyAccessedAPICategoryUserDefaults",
            &["CA92.1"],
        )]))
        .write_xml_nosync(dir.join("PrivacyInfo.xcprivacy"))
        .unwrap();
    };
    let audit = || audit_app_privacy_manifests(&app, ExportMethod::AppStore);
    let errors_91053 = |issues: &[PreflightIssue]| {
        issues
            .iter()
            .filter(|i| i.code == "ITMS-91053" && i.severity == "error")
            .cloned()
            .collect::<Vec<_>>()
    };
    let sdk_only = |issues: &[PreflightIssue]| {
        issues
            .iter()
            .filter(|i| i.code == "XCLOOM-PRIVACY-SDK-ONLY")
            .cloned()
            .collect::<Vec<_>>()
    };

    // Declared only by the SDK's resource-bundle manifest: a warning, never an error.
    declare_user_defaults(&sdk_bundle);
    let issues = audit();
    assert!(errors_91053(&issues).is_empty(), "{issues:?}");
    let warn = sdk_only(&issues);
    assert_eq!(warn.len(), 1, "{issues:?}");
    assert_eq!(warn[0].severity, "warning");
    assert!(
        warn[0].message.contains(
            "NSPrivacyAccessedAPICategoryUserDefaults is declared only by SDK manifests (RootRule.app/SomeSDK_SomeSDK.bundle/PrivacyInfo.xcprivacy). That covers calls made by those statically linked SDKs; if the app's own code calls these APIs, declare NSPrivacyAccessedAPICategoryUserDefaults in the app's root PrivacyInfo.xcprivacy."
        ),
        "{}",
        warn[0].message
    );

    // The root manifest declares it: clean.
    declare_user_defaults(&app);
    let issues = audit();
    assert!(issues.is_empty(), "{issues:?}");

    // No manifest declares it, with and without a root manifest: ITMS-91053 error.
    write_empty_root_manifest(&sdk_bundle);
    write_empty_root_manifest(&app);
    let errs = errors_91053(&audit());
    assert_eq!(errs.len(), 1, "{errs:?}");
    assert!(errs[0]
        .message
        .contains("root PrivacyInfo.xcprivacy does not validly declare"));
    fs::remove_file(app.join("PrivacyInfo.xcprivacy")).unwrap();
    let issues = audit();
    let errs = errors_91053(&issues);
    assert_eq!(errs.len(), 1, "{issues:?}");
    assert!(errs[0]
        .message
        .contains("app has no root PrivacyInfo.xcprivacy"));
    assert!(sdk_only(&issues).is_empty());

    // SDK manifests are still validated.
    fs::write(sdk_bundle.join("PrivacyInfo.xcprivacy"), b"not a plist").unwrap();
    assert!(
        audit()
            .iter()
            .any(|i| i.code == "ITMS-91056" && i.message.contains("SomeSDK_SomeSDK.bundle")),
        "invalid SDK manifest must be reported"
    );
}
