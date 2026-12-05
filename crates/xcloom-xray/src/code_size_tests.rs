use super::*;
use crate::symbols::UNATTRIBUTED_MODULE;

const TEXT_VM: u64 = 0x1_0000_0000;

struct MachoSpec<'a> {
    /// `(section name, vmaddr, size)`, all in `__TEXT`.
    sections: &'a [(&'a str, u64, u64)],
    function_starts: &'a [u64],
    /// `(vmaddr, 1-based section, name, external)`.
    symbols: &'a [(u64, u8, &'a str, bool)],
}

fn uleb(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            break;
        }
        out.push(b | 0x80);
    }
}

/// Minimal arm64 executable: `LC_UUID`, one `__TEXT` segment, `LC_FUNCTION_STARTS`, `LC_SYMTAB`.
fn build_macho(spec: &MachoSpec<'_>) -> Vec<u8> {
    let seg_size = 72 + 80 * spec.sections.len();
    let sizeofcmds = 24 + seg_size + 16 + 24;
    let data_start = 32 + sizeofcmds;

    let mut fstarts = Vec::new();
    let mut prev = TEXT_VM;
    for &a in spec.function_starts {
        uleb(a - prev, &mut fstarts);
        prev = a;
    }
    fstarts.push(0);
    let mut strtab = vec![0u8];
    let mut nlist = Vec::new();
    for &(addr, sect, name, external) in spec.symbols {
        nlist.extend_from_slice(&(strtab.len() as u32).to_le_bytes());
        nlist.push(if external { 0x0f } else { 0x0e });
        nlist.push(sect);
        nlist.extend_from_slice(&0u16.to_le_bytes());
        nlist.extend_from_slice(&addr.to_le_bytes());
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
    }
    let fstarts_off = data_start;
    let symoff = fstarts_off + fstarts.len();
    let stroff = symoff + nlist.len();

    let mut b = Vec::new();
    for v in [
        0xfeed_facfu32,
        0x0100_000c,
        0,
        2,
        4,
        sizeofcmds as u32,
        0,
        0,
    ] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    b.extend_from_slice(&0x1bu32.to_le_bytes());
    b.extend_from_slice(&24u32.to_le_bytes());
    b.extend_from_slice(&[0x5a; 16]);

    b.extend_from_slice(&0x19u32.to_le_bytes());
    b.extend_from_slice(&(seg_size as u32).to_le_bytes());
    b.extend_from_slice(b"__TEXT\0\0\0\0\0\0\0\0\0\0");
    for v in [TEXT_VM, 0x10_0000, 0, 0] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    for v in [5u32, 5, spec.sections.len() as u32, 0] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    for &(name, addr, size) in spec.sections {
        let mut n = [0u8; 16];
        n[..name.len()].copy_from_slice(name.as_bytes());
        b.extend_from_slice(&n);
        b.extend_from_slice(b"__TEXT\0\0\0\0\0\0\0\0\0\0");
        b.extend_from_slice(&addr.to_le_bytes());
        b.extend_from_slice(&size.to_le_bytes());
        b.extend_from_slice(&[0u8; 32]);
    }

    b.extend_from_slice(&0x26u32.to_le_bytes());
    b.extend_from_slice(&16u32.to_le_bytes());
    b.extend_from_slice(&(fstarts_off as u32).to_le_bytes());
    b.extend_from_slice(&(fstarts.len() as u32).to_le_bytes());

    b.extend_from_slice(&0x02u32.to_le_bytes());
    b.extend_from_slice(&24u32.to_le_bytes());
    for v in [
        symoff as u32,
        spec.symbols.len() as u32,
        stroff as u32,
        strtab.len() as u32,
    ] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    assert_eq!(b.len(), data_start);
    b.extend_from_slice(&fstarts);
    b.extend_from_slice(&nlist);
    b.extend_from_slice(&strtab);
    b
}

const ACCESSOR: &str = "_$s4GRDB5TableVMa";
const SHOP_A: &str = "_$s4Shop4CartV5totalSivg";
const SHOP_B: &str = "_$s4Shop4CartV3addyyF";
const GRDB_SPECIALIZED_IN_SHOP: &str = "_$s4GRDB8DatabaseC7executeyyFSi_Tg5";
const GRDB_LOCAL: &str = "_$s4GRDB8DatabaseC4openyyF";

/// `__text` at 0x1000 (0x400 bytes) with five functions; only the first keeps a (global)
/// symbol, as in a Release build with `STRIP_STYLE=non-global`. `__const` holds one global
/// data symbol.
fn stripped_binary() -> Vec<u8> {
    build_macho(&MachoSpec {
        sections: &[
            ("__text", TEXT_VM + 0x1000, 0x400),
            ("__const", TEXT_VM + 0x2000, 0x100),
        ],
        function_starts: &[
            TEXT_VM + 0x1000,
            TEXT_VM + 0x1040,
            TEXT_VM + 0x1100,
            TEXT_VM + 0x1200,
            TEXT_VM + 0x1300,
        ],
        symbols: &[
            (TEXT_VM + 0x1000, 1, ACCESSOR, true),
            (TEXT_VM + 0x2000, 2, "_$s4Shop4CartVMn", true),
        ],
    })
}

fn dsym_facts() -> DsymFacts {
    DsymFacts {
        path: "/tmp/Shop.app.dSYM/Contents/Resources/DWARF/Shop".into(),
        symbols: vec![
            (TEXT_VM + 0x1000, ACCESSOR.into()),
            (TEXT_VM + 0x1040, GRDB_LOCAL.into()),
            (TEXT_VM + 0x1100, SHOP_A.into()),
            (TEXT_VM + 0x1200, GRDB_SPECIALIZED_IN_SHOP.into()),
            (TEXT_VM + 0x1300, SHOP_B.into()),
            (TEXT_VM + 0x2000, "_$s4Shop4CartVMn".into()),
            (TEXT_VM + 0x2080, "_$s4GRDB5TableVMn".into()),
        ],
        // Unit 1 (a GRDB source file) covers the first two functions, unit 2 (a Shop file)
        // the other three.
        units: vec![
            (TEXT_VM + 0x1000, TEXT_VM + 0x1100, 1),
            (TEXT_VM + 0x1100, TEXT_VM + 0x1400, 2),
        ],
    }
}

#[test]
fn stripped_binary_sizes_functions_from_function_starts_not_the_next_global_symbol() {
    let layout = parse_binary_layout(&stripped_binary()).unwrap();
    assert_eq!(
        layout.uuid.as_deref(),
        Some("5A5A5A5A-5A5A-5A5A-5A5A-5A5A5A5A5A5A")
    );
    let sum = attribute_layout(&layout, None, 10).unwrap();
    assert_eq!(sum.source, SOURCE_FUNCTION_STARTS);
    // The accessor is 0x40 bytes. Measuring to the next global symbol would give it the whole
    // 0x400-byte section.
    assert_eq!(
        sum.symbol_bytes
            .get("type metadata accessor for GRDB.Table"),
        Some(&0x40)
    );
    assert_eq!(sum.module_bytes.get("GRDB"), Some(&0x40));
    assert_eq!(sum.total_attributed_bytes, 0x40);
    assert_eq!(sum.unattributed_bytes, 0x400 - 0x40);
    // Data is not sized without local symbols: no claim about `__const`.
    assert!(sum.data_unsized_reason.is_some());
    assert!(!sum.module_bytes.contains_key("Shop"));
    assert!(sum.dsym_paths.is_empty());
}

#[test]
fn dsym_names_stripped_functions_and_dwarf_units_pick_the_module() {
    let layout = parse_binary_layout(&stripped_binary()).unwrap();
    let facts = dsym_facts();
    let sum = attribute_layout(&layout, Some(&facts), 10).unwrap();
    assert_eq!(sum.source, SOURCE_FUNCTION_STARTS_DSYM);
    assert_eq!(sum.dsym_paths, vec![facts.path.clone()]);
    assert!(sum.data_unsized_reason.is_none());
    // Unit 2 votes Shop 2:1, so the GRDB specialization emitted there counts as Shop, the way
    // a LinkMap charges it to the object file that instantiated it.
    assert_eq!(sum.module_bytes.get("GRDB"), Some(&(0x40 + 0xc0 + 0x80)));
    assert_eq!(
        sum.module_bytes.get("Shop"),
        Some(&(0x100 + 0x100 + 0x100 + 0x80))
    );
    assert_eq!(sum.unattributed_bytes, 0);
    assert_eq!(sum.total_attributed_bytes, 0x400 + 0x100);
    let spec = sum
        .top_symbols
        .iter()
        .find(|s| s.symbol.starts_with("generic specialization"))
        .unwrap();
    assert_eq!((spec.bytes, spec.module.as_str()), (0x100, "Shop"));
    // Data symbols are named by their mangled module.
    assert_eq!(
        sum.symbol_bytes
            .get("nominal type descriptor for GRDB.Table"),
        Some(&0x80)
    );
}

#[test]
fn functions_outside_every_dwarf_unit_fall_back_to_their_symbol_name() {
    let layout = parse_binary_layout(&stripped_binary()).unwrap();
    let mut facts = dsym_facts();
    facts.units.clear();
    facts.symbols.retain(|(a, _)| *a != TEXT_VM + 0x1300);
    let sum = attribute_layout(&layout, Some(&facts), 10).unwrap();
    assert_eq!(
        sum.module_bytes.get("GRDB"),
        Some(&(0x40 + 0xc0 + 0x100 + 0x80))
    );
    assert_eq!(sum.module_bytes.get("Shop"), Some(&(0x100 + 0x80)));
    assert_eq!(sum.unattributed_bytes, 0x100);
    let summary_symbols: Vec<&str> = sum.top_symbols.iter().map(|s| s.module.as_str()).collect();
    assert!(!summary_symbols.contains(&UNATTRIBUTED_MODULE));
}

#[test]
fn unstripped_binary_sizes_data_symbol_to_symbol() {
    let raw = build_macho(&MachoSpec {
        sections: &[
            ("__text", TEXT_VM + 0x1000, 0x80),
            ("__const", TEXT_VM + 0x2000, 0x100),
        ],
        function_starts: &[TEXT_VM + 0x1000, TEXT_VM + 0x1040],
        symbols: &[
            (TEXT_VM + 0x1000, 1, SHOP_A, true),
            (TEXT_VM + 0x1040, 1, "_helper_in_c", false),
            (TEXT_VM + 0x2000, 2, "_$s4Shop4CartVMn", true),
            (TEXT_VM + 0x2040, 2, "_local_table", false),
        ],
    });
    let sum = attribute_macho_code(&raw, &DsymIndex::empty(), 10).unwrap();
    assert!(sum.data_unsized_reason.is_none());
    assert_eq!(sum.module_bytes.get("Shop"), Some(&(0x40 + 0x40)));
    // C names prove no module.
    assert_eq!(sum.unattributed_bytes, 0x40 + 0xc0);
    assert_eq!(sum.symbol_bytes.get("helper_in_c"), Some(&0x40));
}

#[test]
fn swift_module_of_reads_the_leading_module_identifier_only() {
    assert_eq!(swift_module_of("_$s4GRDB5TableVMa"), Some("GRDB"));
    assert_eq!(swift_module_of("$s10HackerNews4ItemV"), Some("HackerNews"));
    assert_eq!(swift_module_of("_$sSa6appendyyxnF"), None);
    assert_eq!(swift_module_of("_$sSo8NSStringC"), None);
    assert_eq!(swift_module_of("_$s99Short"), None);
    assert_eq!(swift_module_of("_main"), None);
    assert_eq!(
        swift_leading_identifiers("_$s5Value4GRDB01_A14ReducerFetcherPTl"),
        Some(("Value", Some("GRDB")))
    );
    assert_eq!(
        swift_leading_identifiers("_$s4GRDB01_AV"),
        Some(("GRDB", None))
    );
}

#[test]
fn module_descriptors_rule_out_associated_type_names() {
    let assoc = "_$s5Value4GRDB01_A14ReducerFetcherPTl";
    let namer = ModuleNamer::new(["_$s4GRDBMXM", "_$s4ShopMXM"].into_iter());
    assert_eq!(namer.module(assoc), Some("GRDB"));
    assert_eq!(namer.module(SHOP_A), Some("Shop"));
    assert_eq!(namer.module("_$s7Unknown4Nope1XV"), None);
    assert_eq!(namer.module("-[Foo bar]"), Some(OBJC_MODULE));
    // A stripped binary has no descriptors; the leading identifier is the best guess.
    assert_eq!(
        ModuleNamer::new(std::iter::empty()).module(assoc),
        Some("Value")
    );
}

#[test]
fn sibling_dsym_bundles_finds_products_and_archive_dsyms() {
    let td = tempfile::TempDir::new().unwrap();
    let products = td.path().join("Release-iphoneos");
    std::fs::create_dir_all(products.join("Shop.app")).unwrap();
    std::fs::create_dir_all(products.join("Shop.app.dSYM")).unwrap();
    std::fs::create_dir_all(products.join("Kit.framework.dSYM")).unwrap();
    std::fs::write(products.join("notes.dSYM"), b"file, not a bundle").unwrap();
    let want = vec![
        products.join("Kit.framework.dSYM"),
        products.join("Shop.app.dSYM"),
    ];
    assert_eq!(
        crate::sibling_dsym_bundles(&products.join("Shop.app")),
        want
    );
    assert_eq!(
        crate::sibling_dsym_bundles(&products.join("Shop.app/Shop")),
        want
    );

    let archive = td.path().join("Shop.xcarchive");
    std::fs::create_dir_all(archive.join("dSYMs/Shop.app.dSYM")).unwrap();
    assert_eq!(
        crate::sibling_dsym_bundles(&archive),
        vec![archive.join("dSYMs/Shop.app.dSYM")]
    );
}

#[test]
fn xray_inputs_read_the_mcp_argument_object() {
    let args = serde_json::json!({
        "target": "/tmp/Shop.app",
        "linkmap": "/tmp/LinkMap.txt",
        "dsym": ["/tmp/Shop.app.dSYM"],
        "markdown": true
    });
    let inputs: crate::XrayInputs = serde_json::from_value(args).unwrap();
    assert_eq!(
        inputs.linkmap.as_deref(),
        Some(std::path::Path::new("/tmp/LinkMap.txt"))
    );
    assert_eq!(
        inputs.dsyms,
        vec![std::path::PathBuf::from("/tmp/Shop.app.dSYM")]
    );
}

#[test]
fn missing_target_reports_that_the_file_does_not_exist() {
    let err = crate::analyze_target(std::path::Path::new("/nonexistent/Shop.ipa")).unwrap_err();
    assert_eq!(
        format!("{err:#}"),
        "X-Ray target does not exist: /nonexistent/Shop.ipa"
    );
}
