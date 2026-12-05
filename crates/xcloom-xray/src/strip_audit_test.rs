use super::*;
use crate::macho_deep::{inspect_macho_deep, SymtabBreakdown};

/// Thin arm64 Mach-O of `filetype` with one `LC_SYMTAB` holding `syms` as
/// `(name, n_type, n_desc, n_value)`, each name stored once per entry.
fn macho_with_symtab(filetype: u32, syms: &[(&str, u8, u16, u64)]) -> Vec<u8> {
    let mut strtab = vec![0u8];
    let mut entries = Vec::new();
    for (name, n_type, n_desc, n_value) in syms {
        entries.push((strtab.len() as u32, *n_type, *n_desc, *n_value));
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
    }
    macho_with_raw_symtab(filetype, &entries, &strtab)
}

/// Thin arm64 Mach-O of `filetype` whose `LC_SYMTAB` holds `entries` as
/// `(n_strx, n_type, n_desc, n_value)` over the string table `strtab`, so entries can share
/// string offsets the way the linker emits them.
fn macho_with_raw_symtab(filetype: u32, entries: &[(u32, u8, u16, u64)], strtab: &[u8]) -> Vec<u8> {
    let mut nlists = Vec::new();
    for (strx, n_type, n_desc, n_value) in entries {
        nlists.extend_from_slice(&strx.to_le_bytes());
        nlists.push(*n_type);
        nlists.push(1);
        nlists.extend_from_slice(&n_desc.to_le_bytes());
        nlists.extend_from_slice(&n_value.to_le_bytes());
    }
    let syms = entries;
    let symoff = 32 + 24;
    let stroff = symoff + nlists.len();
    let mut out = Vec::new();
    for v in [0xfeed_facfu32, 0x0100_000c, 0, filetype, 1, 24, 0, 0] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    for v in [
        2u32,
        24,
        symoff as u32,
        syms.len() as u32,
        stroff as u32,
        strtab.len() as u32,
    ] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out.extend_from_slice(&nlists);
    out.extend_from_slice(strtab);
    out
}

#[test]
fn symtab_classification_separates_local_global_dynamic_and_undefined() {
    let bin = macho_with_symtab(
        MH_EXECUTE,
        &[
            ("_local_helper", 0x0e, 0, 0x1000), // N_SECT, not external
            ("_debug_stab", 0x24, 0, 0x1000),   // N_FUN stab
            ("_$s3App4MainV", 0x0f, 0, 0x2000), // N_SECT | N_EXT
            ("__mh_execute_header", 0x0f, 0x10, 0x1_0000_0000),
            ("_objc_msgSend", 0x01, 0x100, 0), // N_UNDF | N_EXT
        ],
    );
    let audit = inspect_macho_deep("App", &bin).unwrap();
    assert_eq!(audit.filetype, MH_EXECUTE);
    let s = audit.symtab;
    assert_eq!(s.local_symbols, 2);
    assert_eq!(
        s.local_bytes,
        2 * 16 + "_local_helper".len() as u64 + 1 + "_debug_stab".len() as u64 + 1
    );
    assert_eq!(s.global_symbols, 1);
    assert_eq!(s.global_bytes, 16 + "_$s3App4MainV".len() as u64 + 1);
    assert_eq!(s.dynamic_referenced_symbols, 1);
    assert_eq!(s.undefined_symbols, 1);
}

/// A debug build points an `N_FUN` stab and its symbol at the same name, equal names at one
/// string, and a name that ends another (`_main` in `_helper_main`) into the longer one. Each
/// string-table byte counts once, under the kind that keeps it longest, so the strip estimate
/// stays within `LC_SYMTAB` (the `nlist` array plus the string table).
#[test]
fn shared_symbol_names_count_once_and_the_estimate_stays_within_the_symbol_table() {
    let mut strtab = vec![0u8];
    let mut name = |s: &str| {
        let at = strtab.len() as u32;
        strtab.extend_from_slice(s.as_bytes());
        strtab.push(0);
        at
    };
    let helper = name("_helper_with_a_long_descriptive_name");
    let main = name("_helper_main");
    let tail_main = main + "_helper".len() as u32; // "_main"
    let imported = name("_objc_msgSend");
    let strtab_len = strtab.len() as u64;
    let n = |s: &str| s.len() as u64 + 1;
    let mut entries = Vec::new();
    // Enough entries for the local-symbols insight (64 KiB) from the `nlist` array alone.
    for _ in 0..2_100 {
        entries.push((helper, 0x24, 0, 0x1000)); // N_FUN stab
        entries.push((helper, 0x0e, 0, 0x1000)); // local symbol, same name
    }
    entries.push((main, 0x0e, 0, 0x2000)); // local `_helper_main`
    entries.push((tail_main, 0x0f, 0, 0x3000)); // global `_main` inside it
    entries.push((imported, 0x0e, 0, 0x4000)); // local named like an import
    entries.push((imported, 0x01, 0, 0)); // the import itself
    let bin = macho_with_raw_symtab(MH_EXECUTE, &entries, &strtab);
    let audit = inspect_macho_deep("App", &bin).unwrap();
    let s = audit.symtab;
    assert_eq!(audit.symtab_bytes, entries.len() as u64 * 16 + strtab_len);
    assert_eq!(
        (s.local_symbols, s.global_symbols, s.undefined_symbols),
        (4_202, 1, 1)
    );
    // Locals keep only bytes no kept symbol names: the helper once and `_helper` of
    // `_helper_main`; `_main` belongs to the global and `_objc_msgSend` to the import.
    assert_eq!(
        s.local_bytes,
        4_202 * 16 + n("_helper_with_a_long_descriptive_name") + "_helper".len() as u64
    );
    assert_eq!(s.global_bytes, 16 + n("_main"));
    assert_eq!(s.undefined_bytes, 16 + n("_objc_msgSend"));
    assert!(s.local_bytes + s.global_bytes + s.undefined_bytes <= audit.symtab_bytes);

    let insight = symtab_insight(std::slice::from_ref(&audit)).expect("local symbols insight");
    assert_eq!(insight.estimated_savings_bytes, s.local_bytes);
    assert!(insight.estimated_savings_bytes <= audit.symtab_bytes);
}

fn audit(path: &str, filetype: u32, symtab: SymtabBreakdown) -> MachoBinaryAudit {
    MachoBinaryAudit {
        relative_path: path.into(),
        filetype,
        symtab,
        ..Default::default()
    }
}

#[test]
fn unstripped_local_symbols_get_the_strip_settings_advice() {
    let bins = vec![audit(
        "App",
        MH_EXECUTE,
        SymtabBreakdown {
            local_symbols: 9_000,
            local_bytes: 400 * 1024,
            ..Default::default()
        },
    )];
    let i = symtab_insight(&bins).expect("local symbols insight");
    assert_eq!(i.severity, "MEDIUM");
    assert!(
        i.detail.contains("9000 local and debug symbols"),
        "{}",
        i.detail
    );
    assert!(i.detail.contains("STRIP_INSTALLED_PRODUCT=YES"));
    assert_eq!(i.estimated_savings_bytes, 400 * 1024);
}

#[test]
fn already_stripped_executable_explains_what_is_left_without_repeating_settings() {
    // The shape of a Swift app built with STRIP_STYLE=non-global: no local symbols, many
    // exported Swift symbols, and the undefined imports dyld binds.
    let bins = vec![audit(
        "App",
        MH_EXECUTE,
        SymtabBreakdown {
            global_symbols: 7_600,
            global_bytes: 600 * 1024,
            undefined_symbols: 3_048,
            undefined_bytes: 120 * 1024,
            dynamic_referenced_symbols: 1,
            ..Default::default()
        },
    )];
    let i = symtab_insight(&bins).expect("global symbols insight");
    assert_eq!(i.severity, "LOW");
    assert!(i.detail.starts_with("Local symbols are already stripped"));
    assert!(i.detail.contains("7600 defined global symbols"));
    assert!(i.detail.contains("3048 undefined symbols"));
    assert!(i.detail.contains("dyld needs to bind imports"));
    assert!(!i.detail.contains("STRIP_INSTALLED_PRODUCT"));
    assert!(!i.detail.contains("DEPLOYMENT_POSTPROCESSING"));
    assert_eq!(i.estimated_savings_bytes, 600 * 1024);
}

#[test]
fn dylib_exports_and_undefined_imports_alone_are_not_reported() {
    let bins = vec![
        audit(
            "Frameworks/Kit.framework/Kit",
            6,
            SymtabBreakdown {
                global_symbols: 20_000,
                global_bytes: 2 * 1024 * 1024,
                ..Default::default()
            },
        ),
        audit(
            "App",
            MH_EXECUTE,
            SymtabBreakdown {
                undefined_symbols: 5_000,
                undefined_bytes: 300 * 1024,
                ..Default::default()
            },
        ),
    ];
    assert!(symtab_insight(&bins).is_none());
}
