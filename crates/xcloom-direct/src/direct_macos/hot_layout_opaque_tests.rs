//! Byte-level tests for opaque type descriptor decoding and the replaceable-declaration rule,
//! on a synthetic linked image: one section at `BASE` holding a descriptor at +0 whose
//! substitutions point at a `Si` typeref (+0x40) and a witness table accessor entry (+0x48).

use super::super::{SectionBlob, SymEntry};
use super::*;
use object::SymbolIndex;
use std::collections::HashMap;

const SEC: SectionIndex = SectionIndex(1);
const BASE: u64 = 0x1000;
const TYPEREF_AT: usize = 0x40;
const WITNESS_AT: usize = 0x48;
const DECL: &str = "_$s4Demo5tokenQryF";
const WT_LABEL: &str = "_get_witness_table Si4Demo1PHpyHC";
const SUBSTITUTIONS: [&str; 2] = ["Si", "<wt:Si4Demo1PHpyHC>"];

/// `ContextDescriptorFlags` of an opaque type descriptor with `count` substitutions.
fn flags(count: u32) -> u32 {
    CONTEXT_KIND_OPAQUE_TYPE | (count << 16)
}

/// Descriptor bytes: `flags`, a null parent, an optional generic context header (`NumParams`,
/// `NumRequirements`, `NumKeyArguments`, `Flags`) with its parameters and requirements, then two
/// relative pointers to the typeref and the witness table entry.
fn descriptor(flags: u32, generic: Option<[u16; 4]>) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend(flags.to_le_bytes());
    d.extend(0i32.to_le_bytes());
    if let Some(header) = generic {
        for v in header {
            d.extend(v.to_le_bytes());
        }
        d.extend(std::iter::repeat_n(
            0x80u8,
            (usize::from(header[0]) + 3) & !3,
        ));
        d.extend(std::iter::repeat_n(0u8, usize::from(header[1]) * 12));
    }
    for target in [TYPEREF_AT, WITNESS_AT] {
        let rel = i32::try_from(target - d.len()).unwrap();
        d.extend(rel.to_le_bytes());
    }
    d.resize(TYPEREF_AT, 0);
    d.extend(b"Si\0");
    d.resize(WITNESS_AT, 0);
    d.extend([WITNESS_TABLE_MARKER, 0x09, 0, 0, 0, 0, 0]);
    d
}

/// A linked-image view of `data` with `(name, address)` symbols; `None` is undefined.
fn view<'a>(data: &'a [u8], syms: &[(&str, Option<u64>)]) -> MachoAbiView<'a> {
    let mut symbols = HashMap::new();
    let mut syms_by_sec_off: HashMap<(SectionIndex, usize), Vec<String>> = HashMap::new();
    for (i, (name, addr)) in syms.iter().enumerate() {
        symbols.insert(
            SymbolIndex(i),
            SymEntry {
                name: name.to_string(),
                addr: addr.unwrap_or(0),
                section: addr.map(|_| SEC),
            },
        );
        if let Some(off) = addr.and_then(|a| a.checked_sub(BASE)) {
            syms_by_sec_off
                .entry((SEC, usize::try_from(off).unwrap()))
                .or_default()
                .push(name.to_string());
        }
    }
    MachoAbiView {
        is_relocatable: false,
        sections: HashMap::from([(
            SEC,
            SectionBlob {
                segment: "__TEXT".into(),
                name: "__constg_swiftt".into(),
                addr: BASE,
                data,
            },
        )]),
        section_order: vec![SEC],
        symbols,
        syms_by_sec_off,
        syms_by_addr: HashMap::new(),
        relocs: HashMap::new(),
        chained_binds: HashMap::new(),
        chained_rebases: HashMap::new(),
    }
}

fn qomq(decl: &str) -> String {
    format!("{decl}{DESCRIPTOR_SUFFIX}")
}

/// The one declaration `collect` finds in `data` with a descriptor symbol at `desc_addr`.
fn collect_one(data: &[u8], desc_addr: u64) -> OpaqueTypeAbi {
    let desc = qomq(DECL);
    let label_addr = BASE + WITNESS_AT as u64;
    let found = collect(&view(
        data,
        &[
            (desc.as_str(), Some(desc_addr)),
            (WT_LABEL, Some(label_addr)),
        ],
    ));
    assert_eq!(found.keys().collect::<Vec<_>>(), [DECL], "{found:?}");
    found[DECL].clone()
}

#[test]
fn descriptors_decode_and_malformed_ones_fail_closed() {
    let read = || OpaqueSubstitutions::Read(SUBSTITUTIONS.map(String::from).to_vec());
    let generic = |gflags: u16| Some([1, 0, 1, gflags]);
    let truncated = |mut d: Vec<u8>, len: usize| {
        d.truncate(len);
        d
    };
    let cases: Vec<(&str, Vec<u8>, u64, Option<&str>)> = vec![
        ("plain descriptor", descriptor(flags(2), None), BASE, None),
        (
            "generic descriptor",
            descriptor(flags(2) | CONTEXT_IS_GENERIC, generic(0)),
            BASE,
            None,
        ),
        (
            "wrong context kind (struct)",
            descriptor(0x11 | (2 << 16), None),
            BASE,
            Some("kind 17 is not an opaque type"),
        ),
        (
            "non-zero version byte",
            descriptor(flags(2) | (1 << 8), None),
            BASE,
            Some("context descriptor version 1 is not decoded"),
        ),
        (
            "non-zero generic context flags",
            descriptor(flags(2) | CONTEXT_IS_GENERIC, generic(1)),
            BASE,
            Some("generic context flags 0x1 are not decoded"),
        ),
        (
            "no substitutions",
            descriptor(flags(0), None),
            BASE,
            Some("lists no underlying type"),
        ),
        (
            "substitution count past the section",
            descriptor(flags(0xFFFF), None),
            BASE,
            Some("65535 substitution reference(s) run past the section"),
        ),
        (
            "truncated flags",
            truncated(descriptor(flags(2), None), 2),
            BASE,
            Some("u32 out of bounds at +0"),
        ),
        (
            "truncated generic header",
            truncated(descriptor(flags(2) | CONTEXT_IS_GENERIC, generic(0)), 12),
            BASE,
            Some("u16 out of bounds at +14"),
        ),
        (
            "descriptor below its section",
            descriptor(flags(2), None),
            BASE - 0x10,
            Some("descriptor at 0xff0 lies before its section at 0x1000"),
        ),
    ];
    for (name, data, addr, want_err) in cases {
        let got = collect_one(&data, addr).substitutions;
        match want_err {
            None => assert_eq!(got, read(), "{name}"),
            Some(needle) => assert!(
                matches!(&got, OpaqueSubstitutions::Unreadable(why) if why.contains(needle)),
                "{name}: want Unreadable containing {needle:?}, got {got:?}"
            ),
        }
    }

    // The witness table entry is recognized only through its `_get_witness_table` label.
    let data = descriptor(flags(2), None);
    let desc = qomq(DECL);
    let unlabeled = collect(&view(&data, &[(desc.as_str(), Some(BASE))]));
    assert!(
        matches!(&unlabeled[DECL].substitutions, OpaqueSubstitutions::Unreadable(why) if why.contains("witness table accessor at +72 has no label")),
        "{unlabeled:?}"
    );

    // A descriptor referenced but not defined here belongs to another image.
    let undefined = collect(&view(
        &data,
        &[
            (desc.as_str(), None),
            (WT_LABEL, Some(BASE + WITNESS_AT as u64)),
        ],
    ));
    assert!(undefined.is_empty(), "{undefined:?}");
}

#[test]
fn replaceable_follows_defined_accessor_vars_and_replacement_slots() {
    const SLOT_ADDR: Option<u64> = Some(BASE + 0x60);
    let data = descriptor(flags(2), None);
    let label = (WT_LABEL, Some(BASE + WITNESS_AT as u64));
    let cases = [
        ("no accessor var or slot", DECL, None, None, false),
        (
            "defined QOMk",
            DECL,
            Some("_$s4Demo5tokenQryFQOMk"),
            SLOT_ADDR,
            true,
        ),
        (
            "undefined QOMk",
            DECL,
            Some("_$s4Demo5tokenQryFQOMk"),
            None,
            false,
        ),
        // `fileprivate func token() -> some P`: a non-external `TX` slot and no `QOMk`.
        (
            "defined function TX slot",
            DECL,
            Some("_$s4Demo5tokenQryFTX"),
            SLOT_ADDR,
            true,
        ),
        (
            "undefined function TX slot",
            DECL,
            Some("_$s4Demo5tokenQryFTX"),
            None,
            false,
        ),
        (
            "property getter slot",
            "_$s4Demo1SV1xQrvp",
            Some("_$s4Demo1SV1xQrvgTX"),
            SLOT_ADDR,
            true,
        ),
        (
            "property setter slot",
            "_$s4Demo1SV1xQrvp",
            Some("_$s4Demo1SV1xQrvsTX"),
            SLOT_ADDR,
            true,
        ),
        (
            "static property getter slot",
            "_$s4Demo1SV1xQrvpZ",
            Some("_$s4Demo1SV1xQrvgZTX"),
            SLOT_ADDR,
            true,
        ),
        (
            "instance getter slot for a static property",
            "_$s4Demo1SV1xQrvpZ",
            Some("_$s4Demo1SV1xQrvgTX"),
            SLOT_ADDR,
            false,
        ),
        (
            "subscript getter slot",
            "_$s4Demo1SVyQrSicip",
            Some("_$s4Demo1SVyQrSicigTX"),
            SLOT_ADDR,
            true,
        ),
        (
            "another property's getter slot",
            "_$s4Demo1SV1xQrvp",
            Some("_$s4Demo1SV1yQrvgTX"),
            SLOT_ADDR,
            false,
        ),
        (
            "function slot for a property stem",
            "_$s4Demo1SV1xQrvp",
            Some("_$s4Demo1SV1xQrvTX"),
            SLOT_ADDR,
            false,
        ),
        // Effectful `fileprivate` declarations, names recorded from Swift 6.4.2
        // (`swiftc -Xfrontend -enable-implicit-dynamic`, `nm`): a `get async throws` accessor's
        // slot has no effect suffix, static or not; a function's effects are in its declaration.
        (
            "fileprivate async throws getter slot",
            "_$s4Demo1SV1c33_0BDAF4FFAE18A669B8060D385A9E17D4LLQrvp",
            Some("_$s4Demo1SV1c33_0BDAF4FFAE18A669B8060D385A9E17D4LLQrvgTX"),
            SLOT_ADDR,
            true,
        ),
        (
            "fileprivate static async throws getter slot",
            "_$s4Demo1SV1d33_0BDAF4FFAE18A669B8060D385A9E17D4LLQrvpZ",
            Some("_$s4Demo1SV1d33_0BDAF4FFAE18A669B8060D385A9E17D4LLQrvgZTX"),
            SLOT_ADDR,
            true,
        ),
        (
            "fileprivate async throws function slot",
            "_$s4Demo3tok33_0BDAF4FFAE18A669B8060D385A9E17D4LLQryYaKF",
            Some("_$s4Demo3tok33_0BDAF4FFAE18A669B8060D385A9E17D4LLQryYaKFTX"),
            SLOT_ADDR,
            true,
        ),
    ];
    for (name, decl, slot, slot_addr, want) in cases {
        let desc = qomq(decl);
        let mut syms = vec![(desc.as_str(), Some(BASE)), label];
        if let Some(slot) = slot {
            syms.push((slot, slot_addr));
        }
        let found = collect(&view(&data, &syms));
        assert_eq!(found[decl].replaceable, want, "{name}: {found:?}");
        assert!(
            matches!(found[decl].substitutions, OpaqueSubstitutions::Read(_)),
            "{name}"
        );
    }
}
