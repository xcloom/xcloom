//! Opaque result type descriptors (`<decl>QOMQ`) for the hot-patch binary verifier.
//!
//! A hot patch replaces a function through its dynamic-replacement `TX` slot, but code in files
//! the patch does not recompile reaches the metadata of the function's opaque result type
//! through the baseline's opaque type descriptor accessor (`QOMg`, which reads the `QOMk`
//! variable that `hot_rebind.c` never touches). When the patch changes the underlying type of
//! `some P`, those callers size and copy the returned value with the old type's metadata while
//! the patched function writes the new type: a stack buffer overflow
//! (`tests/direct_hot_opaque_oracle.rs`). SwiftUI's `View` is `@_typeEraser(AnyView)`, so with
//! `-enable-implicit-dynamic` every `some View` result is `AnyView` in both the baseline and the
//! patch and compares equal here.
//!
//! Only declarations the baseline can have replaced are compared: those with a defined
//! dynamically replaceable descriptor accessor (`<decl>QOMk`), or a defined dynamic-replacement
//! slot for the declaration's own code (`<decl>TX` for a function, an accessor's slot such as
//! `<stem>vgTX` for a property `<stem>vp` or `<stem>igTX` for a subscript `<stem>ip`).
//! `hot_rebind.c` rebinds every defined `TX` slot, external or not, but a baseline built without
//! `-enable-private-imports` (the Direct Engine's) emits `QOMk` only for declarations visible
//! outside their file: a `fileprivate func f() -> some P` has a `TX` slot and no `QOMk`, and a
//! baseline closure that calls it still sizes the result with the baseline descriptor. A
//! declaration with neither keeps running its baseline code with its baseline types whatever
//! the patch contains; stored properties are covered by the field layout check instead.
//!
//! `TargetOpaqueTypeDescriptor` (`include/swift/ABI/Metadata.h`): `Flags` (u32; kind 4 in the low
//! five bits, `IsGeneric` 0x80, a version byte that must be 0 in bits 8-15, the number of
//! substitutions in the high sixteen bits), `Parent` (i32), then for a generic declaration a
//! `TargetGenericContextDescriptorHeader`
//! (`NumParams`, `NumRequirements`, `NumKeyArguments`, `Flags`: four u16) followed by the
//! parameters (one byte each, padded to four) and twelve-byte requirements, and finally one
//! relative pointer per substitution: the underlying type's mangled name, then a witness table
//! accessor for each protocol the opaque type conforms to (`0xFF`, then a `0x09` symbolic
//! accessor reference, labeled `_get_witness_table <conformance>` in `__swift5_typeref`).

use super::{read_u16_le, read_u32_le, BinaryLayoutChange, MachoAbiView, ResolvedTarget};
use anyhow::{anyhow, bail, Result};
use object::SectionIndex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

const DESCRIPTOR_SUFFIX: &str = "QOMQ";
const REPLACEABLE_ACCESSOR_VAR_SUFFIX: &str = "QOMk";
const REPLACEMENT_SLOT_SUFFIX: &str = "TX";
const CONTEXT_KIND_OPAQUE_TYPE: u32 = 4;
const CONTEXT_IS_GENERIC: u32 = 0x80;

/// One declaration's opaque result type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpaqueTypeAbi {
    /// `<decl>QOMk` or a `TX` slot for the declaration's code is defined: a patch can replace
    /// the declaration while other baseline code keeps the baseline descriptor.
    pub replaceable: bool,
    pub substitutions: OpaqueSubstitutions,
}

/// The substitutions of an opaque result type (its underlying types and their witness tables)
/// as canonical strings, or why they could not be read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OpaqueSubstitutions {
    Read(Vec<String>),
    Unreadable(String),
}

/// Every opaque type descriptor defined in the image, keyed by its declaration's mangled name
/// (the symbol without `QOMQ`). A descriptor that does not decode is recorded as
/// [`OpaqueSubstitutions::Unreadable`] instead of failing the whole image, so only a patch that
/// touches that declaration fails closed.
pub(super) fn collect(view: &MachoAbiView<'_>) -> BTreeMap<String, OpaqueTypeAbi> {
    let slots: HashSet<&str> = view
        .symbols
        .values()
        .filter(|s| s.section.is_some())
        .map(|s| s.name.as_str())
        .filter(|n| {
            n.ends_with(REPLACEABLE_ACCESSOR_VAR_SUFFIX) || n.ends_with(REPLACEMENT_SLOT_SUFFIX)
        })
        .collect();
    let mut out = BTreeMap::new();
    for sym in view.symbols.values() {
        let Some(decl) = sym
            .name
            .strip_suffix(DESCRIPTOR_SUFFIX)
            .filter(|d| d.starts_with("_$s"))
        else {
            continue;
        };
        // An undefined reference names another image's descriptor, not one of this image's
        // declarations.
        let Some(sidx) = sym.section else {
            continue;
        };
        let substitutions = match read_substitutions(view, sidx, sym.addr) {
            Ok(subs) => OpaqueSubstitutions::Read(subs),
            Err(e) => OpaqueSubstitutions::Unreadable(format!("{e:#}")),
        };
        out.insert(
            decl.to_string(),
            OpaqueTypeAbi {
                replaceable: is_replaceable(decl, &slots),
                substitutions,
            },
        );
    }
    out
}

/// Accessor codes of a property or subscript (`docs/ABI/Mangling.rst`, `ACCESSOR`) whose
/// replacement can produce or store a value of the storage's opaque type.
const STORAGE_ACCESSORS: &[&str] = &[
    "g", "G", "s", "r", "x", "M", "y", "w", "W", "i", "lu", "lO", "lo", "lp", "au", "aO", "ao",
    "ap",
];

/// `<decl>QOMk` or `<decl>TX` is defined, or for storage (`<stem>vp`, `<stem>ip`, either with a
/// trailing `Z` when static) one of its accessors has a defined `TX` slot. An accessor's name
/// carries no `async`/`throws` effects (`get async throws` is `<stem>vgTX`, Swift 6.4.2), unlike
/// a function's, whose effects are part of `<decl>` (`...QryYaKF`).
fn is_replaceable(decl: &str, slots: &HashSet<&str>) -> bool {
    let defined = |name: String| slots.contains(name.as_str());
    if defined(format!("{decl}{REPLACEABLE_ACCESSOR_VAR_SUFFIX}"))
        || defined(format!("{decl}{REPLACEMENT_SLOT_SUFFIX}"))
    {
        return true;
    }
    let (storage, is_static) = match decl.strip_suffix('Z') {
        Some(s) => (s, "Z"),
        None => (decl, ""),
    };
    let Some((stem, kind)) = storage
        .strip_suffix("vp")
        .map(|s| (s, 'v'))
        .or_else(|| storage.strip_suffix("ip").map(|s| (s, 'i')))
    else {
        return false;
    };
    STORAGE_ACCESSORS.iter().any(|acc| {
        defined(format!(
            "{stem}{kind}{acc}{is_static}{REPLACEMENT_SLOT_SUFFIX}"
        ))
    })
}

fn read_substitutions(
    view: &MachoAbiView<'_>,
    sidx: SectionIndex,
    addr: u64,
) -> Result<Vec<String>> {
    let sec = view
        .sections
        .get(&sidx)
        .ok_or_else(|| anyhow!("missing descriptor section"))?;
    let off = addr
        .checked_sub(sec.addr)
        .and_then(|off| usize::try_from(off).ok())
        .ok_or_else(|| {
            anyhow!(
                "descriptor at {addr:#x} lies before its section at {:#x}",
                sec.addr
            )
        })?;
    let data = sec.data;
    let flags = read_u32_le(data, off)?;
    if flags & 0x1F != CONTEXT_KIND_OPAQUE_TYPE {
        bail!(
            "context descriptor kind {} is not an opaque type",
            flags & 0x1F
        );
    }
    let version = (flags >> 8) & 0xFF;
    if version != 0 {
        bail!("context descriptor version {version} is not decoded");
    }
    let count = (flags >> 16) as usize;
    if count == 0 {
        bail!("opaque type descriptor lists no underlying type");
    }
    let mut cursor = off
        .checked_add(8)
        .ok_or_else(|| anyhow!("descriptor offset overflow"))?;
    if flags & CONTEXT_IS_GENERIC != 0 {
        let num_params = read_u16_le(data, cursor)? as usize;
        let num_reqs = read_u16_le(data, cursor + 2)? as usize;
        let generic_flags = read_u16_le(data, cursor + 6)?;
        if generic_flags != 0 {
            // Type packs, conditional inverted protocols and value generics add trailing
            // records this reader does not walk.
            bail!("generic context flags {generic_flags:#x} are not decoded");
        }
        cursor = num_params
            .checked_add(3)
            .map(|n| n & !3)
            .and_then(|params| num_reqs.checked_mul(12)?.checked_add(params))
            .and_then(|tail| cursor.checked_add(8)?.checked_add(tail))
            .ok_or_else(|| anyhow!("generic context offset overflow"))?;
    }
    if count
        .checked_mul(4)
        .and_then(|len| cursor.checked_add(len))
        .is_none_or(|end| end > data.len())
    {
        bail!("{count} substitution reference(s) run past the section");
    }
    (0..count)
        .map(|i| read_substitution(view, sidx, cursor + 4 * i))
        .collect()
}

const WITNESS_TABLE_MARKER: u8 = 0xFF;
const WITNESS_TABLE_LABEL: &str = "_get_witness_table ";

/// One substitution as a canonical string: a type through `MachoAbiView::decode_typeref`, a
/// witness table accessor as `<wt:conformance>` from the label Swift puts on the entry (the
/// accessor function itself has no symbol in a linked executable). The label's uniquing suffix
/// (`.2`) is dropped; it depends on emission order within one object.
fn read_substitution(view: &MachoAbiView<'_>, sidx: SectionIndex, field: usize) -> Result<String> {
    let (target, _) = view.resolve_rel32(sidx, field, false)?;
    let (t_sec, t_off) = match target {
        ResolvedTarget::Null => bail!("null substitution reference"),
        ResolvedTarget::ExternalSymbol(name) => return Ok(name),
        ResolvedTarget::SectionOffset(t_sec, t_off, _) => (t_sec, t_off),
    };
    let data = view
        .sections
        .get(&t_sec)
        .ok_or_else(|| anyhow!("missing substitution section"))?
        .data;
    if data.get(t_off) != Some(&WITNESS_TABLE_MARKER) {
        return view.decode_typeref(t_sec, t_off);
    }
    let conformance = view
        .syms_by_sec_off
        .get(&(t_sec, t_off))
        .into_iter()
        .flatten()
        .find_map(|s| s.strip_prefix(WITNESS_TABLE_LABEL))
        .map(|s| match s.rsplit_once('.') {
            Some((name, n)) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => name,
            _ => s,
        })
        .ok_or_else(|| anyhow!("witness table accessor at +{t_off} has no label"))?;
    Ok(format!("<wt:{conformance}>"))
}

/// Replaceable baseline declarations whose opaque substitutions differ in a patch object.
/// Declarations the baseline does not have are new: no unchanged code calls them yet.
pub(super) fn diff(
    baseline: &BTreeMap<String, OpaqueTypeAbi>,
    patch: &BTreeMap<String, OpaqueTypeAbi>,
    changes: &mut Vec<BinaryLayoutChange>,
) {
    use OpaqueSubstitutions::{Read, Unreadable};
    for (decl, p) in patch {
        let Some(b) = baseline.get(decl).filter(|b| b.replaceable) else {
            continue;
        };
        match (&b.substitutions, &p.substitutions) {
            (Read(b), Read(p)) if b == p => {}
            (Read(b), Read(p)) => {
                changes.push(BinaryLayoutChange::OpaqueUnderlyingTypeChanged {
                    mangled_base: decl.clone(),
                    detail: format!("{} -> {}", b.join(", "), p.join(", ")),
                });
            }
            (Unreadable(why), _) | (_, Unreadable(why)) => {
                changes.push(BinaryLayoutChange::UnverifiableReflectionMetadata {
                    mangled_base: decl.clone(),
                    detail: format!("opaque type descriptor: {why}"),
                });
            }
        }
    }
}

#[cfg(test)]
#[path = "hot_layout_opaque_tests.rs"]
mod tests;
