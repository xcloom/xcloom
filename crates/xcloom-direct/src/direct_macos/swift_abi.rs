//! Swift ABI interface-hash boundary pruning for cross-module compilation.
//!
//! Uses Apple's `swift-frontend -emit-abi-descriptor-path` (`ABIRoot` JSON) combined with a
//! fail-closed `tree-sitter-swift` CST source supplement (`xcloom_core::swift_syntax`) for
//! compiler-erased / cross-module-inlined declarations (`@inlinable`, `@_transparent`,
//! `@_alwaysEmitIntoClient`, `typealias`, `operator`, `precedencegroup`, `macro`, `@_spi`,
//! `@objc enum` raw values, magic default arguments, and non-`final` `class`/`actor` vtable
//! members) so body-only edits in an upstream Swift module leave the canonical ABI digest
//! unchanged and skip downstream Swift recompilation, while any public, package,
//! testable-internal, stored-property layout, vtable, or inlineable-body change forces a
//! downstream recompile.

use super::action_plan::SwiftSourceReader;
use crate::pbxproj_build::hash_swiftmodule_dir;
use rayon::prelude::*;
use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::env;
use std::fmt;
use std::fs;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use xcloom_core::swift_syntax::{
    extract_swift_abi_surface_cst_compiled, is_safe_non_body_macro_attr, parse_swift_cst,
    tree_sitter::Node,
};

/// Returns true unless `XCLOOM_DIRECT_ABI_PRUNE` is explicitly disabled (`0`/`false`/`no`/`off`).
pub(super) fn abi_pruning_enabled() -> bool {
    match env::var("XCLOOM_DIRECT_ABI_PRUNE") {
        Ok(val) => !matches!(
            val.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        ),
        Err(_) => true,
    }
}

/// Parsed, normalized Swift ABI descriptor (`ABIRoot`) plus per-symbol fingerprint indexes used
/// for both cross-module ABI boundary pruning and intra-module fine-grained per-file `.o` CAS.
#[derive(Debug, Clone)]
pub(super) struct ParsedSwiftAbiDescriptor {
    #[allow(dead_code)]
    pub(super) module_name: String,
    pub(super) canonical_abi_root_digest: [u8; 32],
    /// Top-level declaration `name` -> SHA-256 of all top-level `ABIRoot` nodes with that name.
    pub(super) top_level_fps: BTreeMap<String, [u8; 32]>,
    /// Stripped mangled USR (e.g. `"2PF6SharedV"`, `"Si"`) -> SHA-256 of the full `TypeDecl`
    /// subtree (stored properties, methods, extensions, and conformances).
    pub(super) nominal_fps: BTreeMap<String, [u8; 32]>,
    /// Method/property/subscript `name` across the module -> SHA-256 of all matching decl nodes
    /// (protects `@objc` `dynamicLookup` dependencies).
    pub(super) dynamic_member_fps: BTreeMap<String, [u8; 32]>,
}

/// Canonical upstream Swift module digest plus whether ABI boundary pruning produced it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SwiftAbiDigestResult {
    pub(super) digest: [u8; 32],
    /// True when `digest` comes from the canonical ABI descriptor + source supplement; false when
    /// it fell back (fail-closed or opted out) to raw `.swiftmodule` bytes.
    pub(super) is_abi_pruned: bool,
}

/// Hash raw `.swiftmodule` bytes matching `hash_swiftmodule_dir`.
pub(super) fn raw_swiftmodule_digest(module_name: &str, smod_dir: &Path) -> [u8; 32] {
    let mut sh = Sha256::new();
    hash_swiftmodule_dir(&mut sh, module_name, smod_dir);
    sh.finalize().into()
}

fn strip_swift_usr_prefix(raw: &str) -> Option<&str> {
    let stripped = raw
        .strip_prefix("s:")
        .or_else(|| raw.strip_prefix("$s"))
        .or_else(|| raw.strip_prefix("_$s"))?;
    (!stripped.is_empty()).then_some(stripped)
}

fn finalize_digest_groups(groups: BTreeMap<String, Vec<[u8; 32]>>) -> BTreeMap<String, [u8; 32]> {
    let mut out = BTreeMap::new();
    for (k, mut digs) in groups {
        digs.sort();
        let mut h = Sha256::new();
        h.update(b"xcloom-abi-sym-group-v1\0");
        h.update((digs.len() as u64).to_le_bytes());
        for d in digs {
            h.update(d);
        }
        out.insert(k, h.finalize().into());
    }
    out
}

#[derive(Default)]
struct StreamingAbiCollector {
    top_groups: BTreeMap<String, Vec<[u8; 32]>>,
    nominal_groups: BTreeMap<String, Vec<[u8; 32]>>,
    dynamic_groups: BTreeMap<String, Vec<[u8; 32]>>,
}

struct HashOnlySeed;

impl<'de> DeserializeSeed<'de> for HashOnlySeed {
    type Value = [u8; 32];

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(HashOnlyVisitor)
    }
}

fn hash_scalar_bytes(tag: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(tag);
    h.update((payload.len() as u64).to_le_bytes());
    h.update(payload);
    h.finalize().into()
}

struct HashOnlyVisitor;

impl<'de> Visitor<'de> for HashOnlyVisitor {
    type Value = [u8; 32];

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Sha256::digest(b"N\0").into())
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(Sha256::digest(if v { b"T\0" } else { b"F\0" }).into())
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
        let s = v.to_string();
        Ok(hash_scalar_bytes(b"D", s.as_bytes()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        let s = v.to_string();
        Ok(hash_scalar_bytes(b"D", s.as_bytes()))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E> {
        let s = v.to_string();
        Ok(hash_scalar_bytes(b"D", s.as_bytes()))
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(hash_scalar_bytes(b"S", v.as_bytes()))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut items: Vec<[u8; 32]> = Vec::new();
        while let Some(d) = seq.next_element_seed(HashOnlySeed)? {
            items.push(d);
        }
        let mut h = Sha256::new();
        h.update(b"A");
        h.update((items.len() as u64).to_le_bytes());
        for d in items {
            h.update(d);
        }
        Ok(h.finalize().into())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut fields: Vec<(String, [u8; 32])> = Vec::new();
        while let Some(k) = map.next_key::<String>()? {
            if matches!(k.as_str(), "filePath" | "offset" | "length") {
                let _ = map.next_value::<IgnoredAny>()?;
                continue;
            }
            let d = map.next_value_seed(HashOnlySeed)?;
            fields.push((k, d));
        }
        fields.sort_by(|a, b| a.0.cmp(&b.0));
        let mut h = Sha256::new();
        h.update(b"O");
        h.update((fields.len() as u64).to_le_bytes());
        for (k, d) in fields {
            h.update((k.len() as u64).to_le_bytes());
            h.update(k.as_bytes());
            h.update(d);
        }
        Ok(h.finalize().into())
    }
}

struct CapturedStringOrHashSeed;

impl<'de> DeserializeSeed<'de> for CapturedStringOrHashSeed {
    type Value = ([u8; 32], Option<String>);

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(CapturedStringOrHashVisitor)
    }
}

struct CapturedStringOrHashVisitor;

impl<'de> Visitor<'de> for CapturedStringOrHashVisitor {
    type Value = ([u8; 32], Option<String>);

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("string or JSON value")
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok((hash_scalar_bytes(b"S", v.as_bytes()), Some(v.to_string())))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
        let d = hash_scalar_bytes(b"S", v.as_bytes());
        Ok((d, Some(v)))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok((Sha256::digest(b"N\0").into(), None))
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok((Sha256::digest(if v { b"T\0" } else { b"F\0" }).into(), None))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
        let s = v.to_string();
        Ok((hash_scalar_bytes(b"D", s.as_bytes()), None))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        let s = v.to_string();
        Ok((hash_scalar_bytes(b"D", s.as_bytes()), None))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E> {
        let s = v.to_string();
        Ok((hash_scalar_bytes(b"D", s.as_bytes()), None))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
        Ok((HashOnlyVisitor.visit_seq(seq)?, None))
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        Ok((HashOnlyVisitor.visit_map(map)?, None))
    }
}

struct AbiChildrenSeed<'a> {
    collector: &'a mut StreamingAbiCollector,
    child_depth: usize,
}

impl<'de, 'a> DeserializeSeed<'de> for AbiChildrenSeed<'a> {
    type Value = [u8; 32];

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de, 'a> Visitor<'de> for AbiChildrenSeed<'a> {
    type Value = [u8; 32];

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ABIRoot children array")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut items: Vec<[u8; 32]> = Vec::new();
        while let Some((d, _)) = seq.next_element_seed(AbiNodeSeed {
            collector: self.collector,
            depth: self.child_depth,
        })? {
            items.push(d);
        }
        let mut h = Sha256::new();
        h.update(b"A");
        h.update((items.len() as u64).to_le_bytes());
        for d in items {
            h.update(d);
        }
        Ok(h.finalize().into())
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Sha256::digest(b"N\0").into())
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(Sha256::digest(if v { b"T\0" } else { b"F\0" }).into())
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
        let s = v.to_string();
        Ok(hash_scalar_bytes(b"D", s.as_bytes()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        let s = v.to_string();
        Ok(hash_scalar_bytes(b"D", s.as_bytes()))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E> {
        let s = v.to_string();
        Ok(hash_scalar_bytes(b"D", s.as_bytes()))
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(hash_scalar_bytes(b"S", v.as_bytes()))
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        HashOnlyVisitor.visit_map(map)
    }
}

struct AbiNodeSeed<'a> {
    collector: &'a mut StreamingAbiCollector,
    depth: usize,
}

impl<'de, 'a> DeserializeSeed<'de> for AbiNodeSeed<'a> {
    type Value = ([u8; 32], Option<String>);

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de, 'a> Visitor<'de> for AbiNodeSeed<'a> {
    type Value = ([u8; 32], Option<String>);

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ABI JSON node")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut fields: Vec<(String, [u8; 32])> = Vec::with_capacity(12);
        let mut kind: Option<String> = None;
        let mut name: Option<String> = None;
        let mut usr: Option<String> = None;
        let mut mangled_name: Option<String> = None;

        while let Some(k) = map.next_key::<String>()? {
            if matches!(k.as_str(), "filePath" | "offset" | "length") {
                let _ = map.next_value::<IgnoredAny>()?;
                continue;
            }
            let d = match k.as_str() {
                "children" => map.next_value_seed(AbiChildrenSeed {
                    collector: self.collector,
                    child_depth: self.depth + 1,
                })?,
                "kind" => {
                    let (dig, s) = map.next_value_seed(CapturedStringOrHashSeed)?;
                    kind = s;
                    dig
                }
                "name" => {
                    let (dig, s) = map.next_value_seed(CapturedStringOrHashSeed)?;
                    name = s;
                    dig
                }
                "usr" => {
                    let (dig, s) = map.next_value_seed(CapturedStringOrHashSeed)?;
                    usr = s;
                    dig
                }
                "mangledName" => {
                    let (dig, s) = map.next_value_seed(CapturedStringOrHashSeed)?;
                    mangled_name = s;
                    dig
                }
                _ => map.next_value_seed(HashOnlySeed)?,
            };
            fields.push((k, d));
        }

        fields.sort_by(|a, b| a.0.cmp(&b.0));
        let mut h = Sha256::new();
        h.update(b"O");
        h.update((fields.len() as u64).to_le_bytes());
        for (k, d) in fields {
            h.update((k.len() as u64).to_le_bytes());
            h.update(k.as_bytes());
            h.update(d);
        }
        let node_digest: [u8; 32] = h.finalize().into();

        if self.depth >= 1 {
            if self.depth == 1
                && let Some(ref cname) = name
                && !cname.is_empty()
            {
                self.collector
                    .top_groups
                    .entry(cname.clone())
                    .or_default()
                    .push(node_digest);
            }
            let kind_str = kind.as_deref().unwrap_or("");
            if kind_str == "TypeDecl" {
                let usr_key = usr
                    .as_deref()
                    .and_then(strip_swift_usr_prefix)
                    .or_else(|| mangled_name.as_deref().and_then(strip_swift_usr_prefix));
                if let Some(mangled) = usr_key {
                    self.collector
                        .nominal_groups
                        .entry(mangled.to_string())
                        .or_default()
                        .push(node_digest);
                }
            } else if matches!(kind_str, "Function" | "Var" | "Subscript" | "Constructor")
                && let Some(ref dname) = name
                && !dname.is_empty()
            {
                self.collector
                    .dynamic_groups
                    .entry(dname.clone())
                    .or_default()
                    .push(node_digest);
            }
        }

        Ok((node_digest, if self.depth == 0 { name } else { None }))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok((Sha256::digest(b"N\0").into(), None))
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok((Sha256::digest(if v { b"T\0" } else { b"F\0" }).into(), None))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
        let s = v.to_string();
        Ok((hash_scalar_bytes(b"D", s.as_bytes()), None))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        let s = v.to_string();
        Ok((hash_scalar_bytes(b"D", s.as_bytes()), None))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E> {
        let s = v.to_string();
        Ok((hash_scalar_bytes(b"D", s.as_bytes()), None))
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok((hash_scalar_bytes(b"S", v.as_bytes()), None))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
        Ok((HashOnlyVisitor.visit_seq(seq)?, None))
    }
}

struct TopLevelAbiVisitor {
    expected_module_name: String,
}

impl<'de> Visitor<'de> for TopLevelAbiVisitor {
    type Value = Option<ParsedSwiftAbiDescriptor>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("top-level Swift ABI JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut collector = StreamingAbiCollector::default();
        let mut root_digest_and_name: Option<([u8; 32], Option<String>)> = None;
        while let Some(k) = map.next_key::<String>()? {
            if k == "ABIRoot" {
                root_digest_and_name = Some(map.next_value_seed(AbiNodeSeed {
                    collector: &mut collector,
                    depth: 0,
                })?);
            } else {
                let _ = map.next_value::<IgnoredAny>()?;
            }
        }
        let Some((abi_root_merkle, Some(name))) = root_digest_and_name else {
            return Ok(None);
        };
        if name == "NO_MODULE" || name != self.expected_module_name {
            return Ok(None);
        }
        let mut root_hasher = Sha256::new();
        root_hasher.update(b"xcloom-abi-root-merkle-v2\0");
        root_hasher.update(abi_root_merkle);
        let canonical_abi_root_digest: [u8; 32] = root_hasher.finalize().into();

        Ok(Some(ParsedSwiftAbiDescriptor {
            module_name: name,
            canonical_abi_root_digest,
            top_level_fps: finalize_digest_groups(collector.top_groups),
            nominal_fps: finalize_digest_groups(collector.nominal_groups),
            dynamic_member_fps: finalize_digest_groups(collector.dynamic_groups),
        }))
    }
}

/// Parse and normalize a Swift compiler `-emit-abi-descriptor-path` `.abi.json` file in a single
/// streaming pass (zero `serde_json::Value` DOM allocation, linear O(size) Merkle hashing).
///
/// Fails closed (returns `None`) if the file is missing, unreadable, malformed JSON, lacks
/// `ABIRoot`, or contains Swift driver's empty stub `"NO_MODULE"`.
pub(super) fn parse_swift_abi_descriptor(
    abi_json_path: &Path,
    expected_module_name: &str,
) -> Option<ParsedSwiftAbiDescriptor> {
    if expected_module_name.is_empty() || !abi_json_path.is_file() {
        return None;
    }
    let file = fs::File::open(abi_json_path).ok()?;
    let reader = BufReader::with_capacity(64 * 1024, file);
    let mut de = serde_json::Deserializer::from_reader(reader);
    de.deserialize_map(TopLevelAbiVisitor {
        expected_module_name: expected_module_name.to_string(),
    })
    .ok()
    .flatten()
}

#[cfg(test)]
pub(super) fn parse_swift_abi_descriptor_str(
    raw_json: &str,
    expected_module_name: &str,
) -> Option<ParsedSwiftAbiDescriptor> {
    if expected_module_name.is_empty() {
        return None;
    }
    let mut de = serde_json::Deserializer::from_str(raw_json);
    de.deserialize_map(TopLevelAbiVisitor {
        expected_module_name: expected_module_name.to_string(),
    })
    .ok()
    .flatten()
}

/// Extract a deterministic SHA-256 digest of all Swift declarations whose semantics are omitted
/// from `ABIRoot`, backed by the shared `tree-sitter-swift` CST engine in
/// [`xcloom_core::swift_syntax`].
///
/// Per-file fail-closed fallback: if one sibling file contains newer Swift syntax that
/// `tree-sitter-swift` cannot parse without error nodes, hash that single file's exact raw source
/// bytes instead of returning `None` and disabling ABI boundary pruning and Tier-1/Tier-2 per-file
/// `.o` CAS for the entire module. Any edit to an unparsed file changes its raw digest and
/// conservatively invalidates the module, while edits to cleanly-parsed sibling files still reuse
/// unchanged `.o` artifacts across the rest of the module.
pub(super) fn extract_abi_erased_source_supplement(swift_sources: &[PathBuf]) -> Option<[u8; 32]> {
    let hash_one = |src_path: &PathBuf| -> Option<(String, [u8; 32])> {
        let raw = SwiftSourceReader::read_utf8(src_path).ok()?;
        let mut fh = Sha256::new();
        if let Some(surface) = extract_swift_abi_surface_cst_compiled(&raw) {
            fh.update(b"xcloom-swift-abi-supp-cst-file-v2\0");
            fh.update(surface.as_bytes());
        } else {
            fh.update(b"xcloom-swift-abi-supp-raw-file-v1\0");
            fh.update(raw.as_bytes());
        }
        let fname = src_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("file.swift")
            .to_string();
        Some((fname, fh.finalize().into()))
    };

    let mut per_file_digests: Vec<(String, [u8; 32])> = if swift_sources.len() >= 16 {
        swift_sources
            .par_iter()
            .map(hash_one)
            .collect::<Option<Vec<_>>>()?
    } else {
        swift_sources
            .iter()
            .map(hash_one)
            .collect::<Option<Vec<_>>>()?
    };

    per_file_digests.sort();
    let mut total = Sha256::new();
    total.update(b"xcloom-swift-abi-supp-cst-v2\0");
    total.update((per_file_digests.len() as u64).to_le_bytes());
    for (fname, d) in per_file_digests {
        total.update(fname.as_bytes());
        total.update(b"\0");
        total.update(d);
    }
    Some(total.finalize().into())
}

/// Compute the canonical upstream Swift module ABI digest used in downstream targets' compile CAS
/// keys.
///
/// Fails closed to raw `.swiftmodule` bytes whenever:
/// - `XCLOOM_DIRECT_ABI_PRUNE=0` (opt-out),
/// - optimization is not Debug `-Onone` (Release `-O` may perform cross-module inlining),
/// - `<module_name>.abi.json` is missing/invalid/empty (`NO_MODULE`), or
/// - the ABI-erased source supplement cannot be parsed cleanly.
pub(super) fn compute_swift_module_abi_digest(
    module_name: &str,
    smod_dir: &Path,
    swift_sources: &[PathBuf],
    is_debug_onone: bool,
    enable_testing: bool,
    objc_header_path: Option<&Path>,
) -> (
    SwiftAbiDigestResult,
    Option<ParsedSwiftAbiDescriptor>,
    Option<[u8; 32]>,
) {
    if !abi_pruning_enabled() || !is_debug_onone {
        return (
            SwiftAbiDigestResult {
                digest: raw_swiftmodule_digest(module_name, smod_dir),
                is_abi_pruned: false,
            },
            None,
            None,
        );
    }

    let abi_path = smod_dir.join(format!("{module_name}.abi.json"));
    let parsed_abi = parse_swift_abi_descriptor(&abi_path, module_name);
    let supplement = if parsed_abi.is_some() {
        extract_abi_erased_source_supplement(swift_sources)
    } else {
        None
    };

    let (Some(abi), Some(supp)) = (&parsed_abi, supplement) else {
        return (
            SwiftAbiDigestResult {
                digest: raw_swiftmodule_digest(module_name, smod_dir),
                is_abi_pruned: false,
            },
            parsed_abi,
            supplement,
        );
    };

    let mut h = Sha256::new();
    h.update(b"xcloom-swift-abi-pruned-v4\0");
    h.update(module_name.as_bytes());
    h.update(b"\0");
    h.update([u8::from(enable_testing)]);
    h.update(abi.canonical_abi_root_digest);
    h.update(supp);
    if let Some(hdr) = objc_header_path.filter(|p| p.is_file()) {
        if let Ok(bytes) = fs::read(hdr) {
            h.update([1u8]);
            h.update((bytes.len() as u64).to_le_bytes());
            h.update(&bytes);
        } else {
            return (
                SwiftAbiDigestResult {
                    digest: raw_swiftmodule_digest(module_name, smod_dir),
                    is_abi_pruned: false,
                },
                parsed_abi,
                supplement,
            );
        }
    } else {
        h.update([0u8]);
    }

    (
        SwiftAbiDigestResult {
            digest: h.finalize().into(),
            is_abi_pruned: true,
        },
        parsed_abi,
        supplement,
    )
}

// ---------------------------------------------------------------------------------------------
// Fail-Closed CST Interface Extractor & Incremental Diff Classifier
// ---------------------------------------------------------------------------------------------

/// One top-level declaration in a Swift source file, fingerprinted with only provably-safe
/// non-inlinable, non-opaque function/accessor bodies stripped.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct SwiftTopLevelDeclEntry {
    pub(super) kind: String,
    pub(super) name: String,
    pub(super) cst_digest: [u8; 32],
    /// True iff this declaration is a pure, self-contained nominal type, function, or property
    /// with zero `@` attributes, zero inheritance/protocol conformances, and no `extension`,
    /// `protocol`, `operator`, `precedencegroup`, `macro`, or `#if` constructs anywhere inside.
    pub(super) is_isolated_additive_safe: bool,
}

/// Compact per-file CST declaration-interface summary persisted in `SwiftTargetSnapshot`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct SwiftFileCstSummary {
    pub(super) interface_digest: [u8; 32],
    pub(super) imports_digest: [u8; 32],
    pub(super) has_complex_top_level: bool,
    pub(super) top_level_decls: Vec<SwiftTopLevelDeclEntry>,
}

/// Classification of an incremental Swift file edit relative to its baseline CST summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SwiftFileCstDiff {
    /// Zero declaration/interface changes — safe function or explicitly-typed accessor body edit.
    BodyOnly,
    /// All pre-existing declarations and imports are CST-identical, and only isolated additive
    /// top-level declarations were added (must still be verified disjoint from all other files'
    /// `.swiftdeps` / provided symbols).
    IsolatedAdditive { added_names: Vec<String> },
    /// Interface changed in any way that could affect siblings or `<Module>-Swift.h` -> fail closed.
    UnsafeOrInterfaceChanged,
}

fn is_cst_comment(kind: &str) -> bool {
    matches!(kind, "comment" | "multiline_comment")
}

fn is_cst_string_text(kind: &str) -> bool {
    matches!(
        kind,
        "line_str_text" | "multi_line_str_text" | "raw_str_part" | "raw_str_end_part"
    )
}

fn extract_attr_base_name<'a>(attr_node: Node<'_>, source: &'a str) -> &'a str {
    let raw = source[attr_node.byte_range()].trim();
    let without_at = raw.strip_prefix('@').unwrap_or(raw).trim();
    let base = without_at
        .split(['(', '<', ' ', '\t', '\n', '\r'])
        .next()
        .unwrap_or("");
    base.rsplit('.').next().unwrap_or(base)
}

/// Returns `true` iff `decl`'s direct modifiers/attributes allow stripping its non-opaque body.
/// Fails closed on `@inlinable`, `@_transparent`, `@_alwaysEmitIntoClient`, `@inline`, or any
/// unknown (potentially attached macro) attribute.
fn decl_attrs_allow_body_strip(decl: Node<'_>, source: &str) -> bool {
    let mut cursor = decl.walk();
    for child in decl.children(&mut cursor) {
        if child.kind() == "modifiers" {
            let mut mc = child.walk();
            for m in child.children(&mut mc) {
                if m.kind() == "attribute" {
                    let name = extract_attr_base_name(m, source);
                    if !is_safe_non_body_macro_attr(name) {
                        return false;
                    }
                }
            }
        } else if child.kind() == "attribute" {
            let name = extract_attr_base_name(child, source);
            if !is_safe_non_body_macro_attr(name) {
                return false;
            }
        }
    }
    true
}

/// Returns `true` if `node` (excluding `skip_id`) contains an opaque `some` return type,
/// macro expansion (`#...`), or error node in its signature.
fn signature_has_opaque_or_macro(node: Node<'_>, source: &str, skip_id: Option<usize>) -> bool {
    if Some(node.id()) == skip_id || is_cst_comment(node.kind()) || is_cst_string_text(node.kind())
    {
        return false;
    }
    let kind = node.kind();
    if matches!(
        kind,
        "opaque_type" | "macro_invocation" | "ERROR" | "MISSING"
    ) {
        return true;
    }
    if node.child_count() == 0 {
        let tok = source[node.byte_range()].trim();
        if tok == "some" {
            return true;
        }
        return false;
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if signature_has_opaque_or_macro(child, source, skip_id) {
            return true;
        }
    }
    false
}

fn property_has_explicit_type_and_no_init(prop: Node<'_>) -> bool {
    let mut has_type = false;
    let mut has_init = false;
    let mut cursor = prop.walk();
    for (idx, child) in prop.children(&mut cursor).enumerate() {
        let kind = child.kind();
        let field = prop.field_name_for_child(idx as u32);
        if kind == "type_annotation" {
            has_type = true;
        } else if kind == "pattern" {
            let mut pc = child.walk();
            for sub in child.children(&mut pc) {
                if sub.kind() == "type_annotation" {
                    has_type = true;
                }
            }
        }
        if field == Some("value") || kind == "=" {
            has_init = true;
        }
    }
    has_type && !has_init
}

fn hash_raw_tokens(node: Node<'_>, source: &str, h: &mut Sha256) {
    let kind = node.kind();
    if is_cst_comment(kind) {
        return;
    }
    if node.child_count() == 0 {
        let raw = &source[node.byte_range()];
        let tok = if is_cst_string_text(kind) {
            raw
        } else {
            raw.trim()
        };
        if !tok.is_empty() {
            h.update(b"T");
            h.update((kind.len() as u32).to_le_bytes());
            h.update(kind.as_bytes());
            h.update((tok.len() as u32).to_le_bytes());
            h.update(tok.as_bytes());
        }
        return;
    }
    h.update(b"(");
    h.update((kind.len() as u32).to_le_bytes());
    h.update(kind.as_bytes());
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        hash_raw_tokens(child, source, h);
    }
    h.update(b")");
}

fn hash_computed_property_children(
    parent: Node<'_>,
    source: &str,
    h: &mut Sha256,
    found_explicit: &mut bool,
) -> bool {
    let mut cursor = parent.walk();
    for child in parent.children(&mut cursor) {
        match child.kind() {
            "comment" | "multiline_comment" | "{" | "}" => {}
            "willset_didset_block" => {
                *found_explicit = true;
                if !hash_computed_property_children(child, source, h, found_explicit) {
                    return false;
                }
            }
            "computed_getter" | "computed_setter" | "computed_modify" | "willset_clause"
            | "didset_clause" => {
                *found_explicit = true;
                if !decl_attrs_allow_body_strip(child, source) {
                    hash_raw_tokens(child, source, h);
                } else {
                    h.update(b"(ACC:");
                    h.update(child.kind().as_bytes());
                    let mut cc = child.walk();
                    for sub in child.children(&mut cc) {
                        if matches!(sub.kind(), "statements" | "function_body" | "{" | "}") {
                            continue;
                        }
                        hash_raw_tokens(sub, source, h);
                    }
                    h.update(b")");
                }
            }
            "directive" => {
                return false;
            }
            _ => {}
        }
    }
    true
}

fn hash_computed_property_interface(block: Node<'_>, source: &str, h: &mut Sha256) {
    h.update(b"(COMP_PROP");
    let mut found_explicit = false;
    if !hash_computed_property_children(block, source, h, &mut found_explicit) {
        hash_raw_tokens(block, source, h);
        h.update(b")");
        return;
    }
    if !found_explicit {
        h.update(b"SHORTHAND_GET");
    }
    h.update(b")");
}

fn hash_interface_node(node: Node<'_>, source: &str, h: &mut Sha256) {
    let kind = node.kind();
    if is_cst_comment(kind) {
        return;
    }
    match kind {
        "function_declaration" | "init_declaration" | "deinit_declaration" => {
            let body = node.child_by_field_name("body");
            let can_strip = body.is_some()
                && decl_attrs_allow_body_strip(node, source)
                && !signature_has_opaque_or_macro(node, source, body.map(|b| b.id()));
            if !can_strip {
                hash_raw_tokens(node, source, h);
                return;
            }
            let body_id = body.map(|b| b.id());
            h.update(b"(");
            h.update((kind.len() as u32).to_le_bytes());
            h.update(kind.as_bytes());
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                if Some(child.id()) == body_id {
                    h.update(b"(BODY_STRIPPED)");
                } else {
                    hash_raw_tokens(child, source, h);
                }
            }
            h.update(b")");
        }
        "property_declaration" => {
            let mut computed = None;
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                if child.kind() == "computed_property" {
                    computed = Some(child);
                }
            }
            let can_strip = computed.is_some()
                && property_has_explicit_type_and_no_init(node)
                && decl_attrs_allow_body_strip(node, source)
                && !signature_has_opaque_or_macro(node, source, computed.map(|c| c.id()));
            if !can_strip {
                hash_raw_tokens(node, source, h);
                return;
            }
            let comp_id = computed.map(|c| c.id());
            h.update(b"(property_declaration");
            let mut c2 = node.walk();
            for child in node.children(&mut c2) {
                if Some(child.id()) == comp_id {
                    hash_computed_property_interface(child, source, h);
                } else {
                    hash_raw_tokens(child, source, h);
                }
            }
            h.update(b")");
        }
        "subscript_declaration" => {
            let mut computed = None;
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                if child.kind() == "computed_property" {
                    computed = Some(child);
                }
            }
            let can_strip = computed.is_some()
                && decl_attrs_allow_body_strip(node, source)
                && !signature_has_opaque_or_macro(node, source, computed.map(|c| c.id()));
            if !can_strip {
                hash_raw_tokens(node, source, h);
                return;
            }
            let comp_id = computed.map(|c| c.id());
            h.update(b"(subscript_declaration");
            let mut c2 = node.walk();
            for child in node.children(&mut c2) {
                if Some(child.id()) == comp_id {
                    hash_computed_property_interface(child, source, h);
                } else {
                    hash_raw_tokens(child, source, h);
                }
            }
            h.update(b")");
        }
        "class_declaration" | "protocol_declaration" => {
            if !decl_attrs_allow_body_strip(node, source) {
                hash_raw_tokens(node, source, h);
                return;
            }
            let body = node.child_by_field_name("body");
            let body_id = body.map(|b| b.id());
            h.update(b"(");
            h.update((kind.len() as u32).to_le_bytes());
            h.update(kind.as_bytes());
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                if Some(child.id()) == body_id {
                    h.update(b"(TYPE_BODY");
                    let mut bc = child.walk();
                    for member in child.children(&mut bc) {
                        hash_interface_node(member, source, h);
                    }
                    h.update(b")");
                } else {
                    hash_raw_tokens(child, source, h);
                }
            }
            h.update(b")");
        }
        _ => hash_raw_tokens(node, source, h),
    }
}

fn is_plain_swift_ident(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn subtree_disallows_isolated_additive(node: Node<'_>, source: &str) -> bool {
    let kind = node.kind();
    if is_cst_comment(kind) {
        return false;
    }
    if matches!(
        kind,
        "attribute"
            | "inheritance_specifier"
            | "type_inheritance_clause"
            | "protocol_declaration"
            | "operator_declaration"
            | "precedence_group_declaration"
            | "macro_declaration"
            | "macro_invocation"
            | "directive"
            | "ERROR"
            | "MISSING"
    ) {
        return true;
    }
    if kind == "class_declaration" {
        let dk = node
            .child_by_field_name("declaration_kind")
            .map(|k| source[k.byte_range()].trim())
            .unwrap_or("");
        if dk == "extension" {
            return true;
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if subtree_disallows_isolated_additive(child, source) {
            return true;
        }
    }
    false
}

fn extract_top_level_decl_kind_and_name(node: Node<'_>, source: &str) -> (String, String, bool) {
    let kind = node.kind();
    match kind {
        "class_declaration" => {
            let dk = node
                .child_by_field_name("declaration_kind")
                .map(|k| source[k.byte_range()].trim())
                .unwrap_or("class");
            let name = node
                .child_by_field_name("name")
                .map(|n| source[n.byte_range()].trim().to_string())
                .unwrap_or_default();
            let candidate_kind = matches!(dk, "struct" | "enum" | "class" | "actor");
            let isolated = candidate_kind
                && is_plain_swift_ident(&name)
                && !subtree_disallows_isolated_additive(node, source);
            (dk.to_string(), name, isolated)
        }
        "function_declaration" => {
            let name = node
                .child_by_field_name("name")
                .map(|n| source[n.byte_range()].trim().to_string())
                .unwrap_or_default();
            let isolated =
                is_plain_swift_ident(&name) && !subtree_disallows_isolated_additive(node, source);
            ("func".to_string(), name, isolated)
        }
        "property_declaration" => {
            fn collect_pattern_binding_idents(
                pat: Node<'_>,
                source: &str,
                idents: &mut Vec<String>,
                has_complex_pattern: &mut bool,
            ) {
                match pat.kind() {
                    "type_annotation" => return,
                    "tuple_pattern" | "wildcard_pattern" | "as_pattern" | "is_pattern" => {
                        *has_complex_pattern = true;
                        return;
                    }
                    "simple_identifier" => {
                        idents.push(source[pat.byte_range()].trim().to_string());
                        return;
                    }
                    _ => {}
                }
                let mut pc = pat.walk();
                for sub in pat.children(&mut pc) {
                    collect_pattern_binding_idents(sub, source, idents, has_complex_pattern);
                }
            }
            let mut idents: Vec<String> = Vec::new();
            let mut has_complex_pattern = false;
            let mut pattern_count = 0usize;
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                if child.kind() == "pattern" {
                    pattern_count += 1;
                    collect_pattern_binding_idents(
                        child,
                        source,
                        &mut idents,
                        &mut has_complex_pattern,
                    );
                }
            }
            let name = if pattern_count == 1 && !has_complex_pattern && idents.len() == 1 {
                idents.into_iter().next().unwrap_or_default()
            } else {
                String::new()
            };
            let isolated =
                is_plain_swift_ident(&name) && !subtree_disallows_isolated_additive(node, source);
            ("property".to_string(), name, isolated)
        }
        "typealias_declaration" => {
            let name = node
                .child_by_field_name("name")
                .map(|n| source[n.byte_range()].trim().to_string())
                .unwrap_or_default();
            ("typealias".to_string(), name, false)
        }
        "protocol_declaration" => {
            let name = node
                .child_by_field_name("name")
                .map(|n| source[n.byte_range()].trim().to_string())
                .unwrap_or_default();
            ("protocol".to_string(), name, false)
        }
        _ => (kind.to_string(), String::new(), false),
    }
}

/// Extract a fail-closed CST declaration-interface summary for one Swift source file.
/// Returns `None` on any syntax error (`has_error()`) or oversize file so callers fail closed.
pub(super) fn extract_swift_file_cst_summary(source: &str) -> Option<SwiftFileCstSummary> {
    let tree = parse_swift_cst(source).ok()?;
    let root = tree.root_node();
    if root.has_error() {
        return None;
    }

    let mut iface_hasher = Sha256::new();
    iface_hasher.update(b"xcloom-swift-cst-iface-v2\0");
    let mut imports_hasher = Sha256::new();
    imports_hasher.update(b"xcloom-swift-cst-imports-v1\0");
    let mut has_complex_top_level = false;
    let mut cond_depth: usize = 0;
    let mut top_level_decls = Vec::new();

    let mut cursor = root.walk();
    for child in root.children(&mut cursor) {
        let kind = child.kind();
        if is_cst_comment(kind) || matches!(kind, ";" | "\n") {
            continue;
        }
        if kind == "ERROR" || kind == "MISSING" || child.has_error() {
            return None;
        }
        hash_interface_node(child, source, &mut iface_hasher);
        iface_hasher.update(b"\x1e");

        if kind == "import_declaration" {
            hash_raw_tokens(child, source, &mut imports_hasher);
            imports_hasher.update(b"\x1e");
            continue;
        }

        if kind == "directive" {
            let d = source[child.byte_range()].trim();
            if d.starts_with("#if") {
                cond_depth += 1;
            } else if d.starts_with("#endif") {
                if cond_depth == 0 {
                    has_complex_top_level = true;
                } else {
                    cond_depth -= 1;
                }
            }
            let mut dh = Sha256::new();
            dh.update(b"xcloom-swift-cst-decl-v2\0");
            hash_raw_tokens(child, source, &mut dh);
            top_level_decls.push(SwiftTopLevelDeclEntry {
                kind: "directive".to_string(),
                name: String::new(),
                cst_digest: dh.finalize().into(),
                is_isolated_additive_safe: false,
            });
            continue;
        }

        let is_known_decl = matches!(
            kind,
            "class_declaration"
                | "protocol_declaration"
                | "function_declaration"
                | "property_declaration"
                | "typealias_declaration"
                | "operator_declaration"
                | "precedence_group_declaration"
                | "macro_declaration"
        );
        if !is_known_decl {
            has_complex_top_level = true;
            continue;
        }
        let (decl_kind, name, raw_isolated) = extract_top_level_decl_kind_and_name(child, source);
        let is_isolated_additive_safe = raw_isolated && cond_depth == 0;
        let mut dh = Sha256::new();
        dh.update(b"xcloom-swift-cst-decl-v2\0");
        hash_interface_node(child, source, &mut dh);
        top_level_decls.push(SwiftTopLevelDeclEntry {
            kind: decl_kind,
            name,
            cst_digest: dh.finalize().into(),
            is_isolated_additive_safe,
        });
    }
    if cond_depth != 0 {
        has_complex_top_level = true;
    }

    Some(SwiftFileCstSummary {
        interface_digest: iface_hasher.finalize().into(),
        imports_digest: imports_hasher.finalize().into(),
        has_complex_top_level,
        top_level_decls,
    })
}

/// Compare baseline (`old`) and current (`new`) CST summaries for one edited Swift source file.
pub(super) fn diff_swift_file_cst(
    old: &SwiftFileCstSummary,
    new: &SwiftFileCstSummary,
) -> SwiftFileCstDiff {
    if old.interface_digest == new.interface_digest {
        return SwiftFileCstDiff::BodyOnly;
    }
    if old.imports_digest != new.imports_digest
        || old.has_complex_top_level
        || new.has_complex_top_level
        || new.top_level_decls.len() <= old.top_level_decls.len()
    {
        return SwiftFileCstDiff::UnsafeOrInterfaceChanged;
    }

    let mut oi = 0usize;
    let mut added_names = Vec::new();
    for nd in &new.top_level_decls {
        if oi < old.top_level_decls.len()
            && old.top_level_decls[oi].kind == nd.kind
            && old.top_level_decls[oi].name == nd.name
            && old.top_level_decls[oi].cst_digest == nd.cst_digest
        {
            oi += 1;
        } else {
            if !nd.is_isolated_additive_safe || nd.name.is_empty() {
                return SwiftFileCstDiff::UnsafeOrInterfaceChanged;
            }
            if added_names.contains(&nd.name) {
                return SwiftFileCstDiff::UnsafeOrInterfaceChanged;
            }
            added_names.push(nd.name.clone());
        }
    }
    if oi != old.top_level_decls.len() || added_names.is_empty() {
        return SwiftFileCstDiff::UnsafeOrInterfaceChanged;
    }
    SwiftFileCstDiff::IsolatedAdditive { added_names }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abi_supplement_ignores_non_inlinable_body_edits_and_catches_inlinable_and_typealias() {
        let td = tempfile::tempdir().unwrap();
        let f1 = td.path().join("Core.swift");
        fs::write(
            &f1,
            r#"
public typealias Score = Int
public struct Widget {
    public var x: Score
    public func compute() -> Score {
        return x + 1
    }
    @inlinable public func fast() -> Score {
        return x * 2
    }
}
"#,
        )
        .unwrap();
        let d_base = extract_abi_erased_source_supplement(std::slice::from_ref(&f1)).unwrap();

        // Body-only edit to non-inlinable `compute()` + extra comments/local struct/closure.
        fs::write(
            &f1,
            r#"
// shifted comment
public typealias Score = Int
public struct Widget {
    public var x: Score
    public func compute() -> Score {
        struct Local { var k = 99 }
        let c = { (v: Int) in v + Local().k }
        return c(x) + 42
    }
    @inlinable public func fast() -> Score {
        return x * 2
    }
}
"#,
        )
        .unwrap();
        let d_body = extract_abi_erased_source_supplement(std::slice::from_ref(&f1)).unwrap();
        assert_eq!(
            d_base, d_body,
            "non-inlinable body edit must not change supplement"
        );

        // Operator edit inside `@inlinable` MUST change supplement!
        fs::write(
            &f1,
            r#"
public typealias Score = Int
public struct Widget {
    public var x: Score
    public func compute() -> Score {
        return x + 1
    }
    @inlinable public func fast() -> Score {
        return x + 2
    }
}
"#,
        )
        .unwrap();
        let d_inl = extract_abi_erased_source_supplement(std::slice::from_ref(&f1)).unwrap();
        assert_ne!(d_base, d_inl, "@inlinable body edit MUST change supplement");

        // `typealias` change MUST change supplement!
        fs::write(
            &f1,
            r#"
public typealias Score = Int64
public struct Widget {
    public var x: Score
    public func compute() -> Score {
        return x + 1
    }
    @inlinable public func fast() -> Score {
        return x * 2
    }
}
"#,
        )
        .unwrap();
        let d_ta = extract_abi_erased_source_supplement(std::slice::from_ref(&f1)).unwrap();
        assert_ne!(d_base, d_ta, "typealias edit MUST change supplement");
    }

    #[test]
    fn parse_abi_descriptor_rejects_no_module_stub_and_normalizes_keys() {
        let stub = r#"{"ABIRoot":{"kind":"Root","name":"NO_MODULE","json_format_version":8},"ConstValues":[]}"#;
        assert!(parse_swift_abi_descriptor_str(stub, "CoreKit").is_none());

        let v1 = r#"{
            "ABIRoot": {
                "kind": "Root",
                "name": "CoreKit",
                "children": [
                    {"kind": "Function", "name": "ping", "usr": "s:7CoreKit4pingSiyF"}
                ]
            },
            "ConstValues": [{"filePath": "/wt1/Core.swift", "offset": 10, "value": "1"}]
        }"#;
        let v2 = r#"{
            "ConstValues": [{"filePath": "/wt2/Core.swift", "offset": 999, "value": "2"}],
            "ABIRoot": {
                "children": [
                    {"usr": "s:7CoreKit4pingSiyF", "name": "ping", "kind": "Function"}
                ],
                "name": "CoreKit",
                "kind": "Root"
            }
        }"#;
        let p1 = parse_swift_abi_descriptor_str(v1, "CoreKit").unwrap();
        let p2 = parse_swift_abi_descriptor_str(v2, "CoreKit").unwrap();
        assert_eq!(p1.canonical_abi_root_digest, p2.canonical_abi_root_digest);
        assert_eq!(p1.top_level_fps, p2.top_level_fps);
        assert!(p1.top_level_fps.contains_key("ping"));
    }

    #[test]
    fn abi_supplement_tracks_non_final_class_and_actor_vtable_members_while_pruning_bodies() {
        let td = tempfile::tempdir().unwrap();
        let f = td.path().join("Vtable.swift");
        fs::write(
            &f,
            r#"
public class Base {
    public var x: Int = 1
    public init() {}
    public func m1() -> Int {
        return x + 111
    }
    public func m2() -> Int {
        return x + 222
    }
    public var computed: Int {
        get { return x + 1 }
    }
}
public actor Counter {
    private var count: Int = 0
    public func read() -> Int { count }
}
public final class Leaf {
    public func run() -> Int { 1 }
}
"#,
        )
        .unwrap();
        let d_base = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();

        // Body-only edit inside class method, computed getter, actor method, and final class
        // adding a private method MUST keep supplement identical!
        fs::write(
            &f,
            r#"
public class Base {
    public var x: Int = 999
    public init() { let _ = 1 }
    public func m1() -> Int {
        let local = 555
        return x + local
    }
    public func m2() -> Int {
        return x + 888
    }
    public var computed: Int {
        get { return x + 42 }
    }
}
public actor Counter {
    private var count: Int = 7
    public func read() -> Int { count + 9 }
}
public final class Leaf {
    private func leafHelper() -> Int { 2 }
    public func run() -> Int { leafHelper() }
}
"#,
        )
        .unwrap();
        let d_body = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
        assert_eq!(
            d_base, d_body,
            "body-only edits inside non-final class/actor methods must still prune cleanly"
        );

        // Adding `fileprivate func fp1()` to non-final `Base` MUST change supplement!
        fs::write(
            &f,
            r#"
public class Base {
    public var x: Int = 1
    public init() {}
    fileprivate func fp1() -> Int { 888 }
    public func m1() -> Int { return x + 111 }
    public func m2() -> Int { return x + 222 }
    public var computed: Int {
        get { return x + 1 }
    }
}
public actor Counter {
    private var count: Int = 0
    public func read() -> Int { count }
}
public final class Leaf {
    public func run() -> Int { 1 }
}
"#,
        )
        .unwrap();
        let d_fp = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
        assert_ne!(
            d_base, d_fp,
            "adding fileprivate method to non-final class MUST invalidate supplement"
        );

        // Adding `internal func i1()` to non-final `Base` MUST change supplement unconditionally!
        fs::write(
            &f,
            r#"
public class Base {
    public var x: Int = 1
    public init() {}
    internal func i1() -> Int { 777 }
    public func m1() -> Int { return x + 111 }
    public func m2() -> Int { return x + 222 }
    public var computed: Int {
        get { return x + 1 }
    }
}
public actor Counter {
    private var count: Int = 0
    public func read() -> Int { count }
}
public final class Leaf {
    public func run() -> Int { 1 }
}
"#,
        )
        .unwrap();
        let d_int = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
        assert_ne!(
            d_base, d_int,
            "adding internal method to non-final class MUST invalidate supplement"
        );

        // Adding `set` accessor to computed property in non-final class MUST change supplement!
        fs::write(
            &f,
            r#"
public class Base {
    public var x: Int = 1
    public init() {}
    public func m1() -> Int { return x + 111 }
    public func m2() -> Int { return x + 222 }
    public var computed: Int {
        get { return x + 1 }
        set { x = newValue }
    }
}
public actor Counter {
    private var count: Int = 0
    public func read() -> Int { count }
}
public final class Leaf {
    public func run() -> Int { 1 }
}
"#,
        )
        .unwrap();
        let d_set = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
        assert_ne!(
            d_base, d_set,
            "adding setter to non-final class computed property MUST invalidate supplement"
        );

        // Adding `private func` to `actor` MUST change supplement!
        fs::write(
            &f,
            r#"
public class Base {
    public var x: Int = 1
    public init() {}
    public func m1() -> Int { return x + 111 }
    public func m2() -> Int { return x + 222 }
    public var computed: Int {
        get { return x + 1 }
    }
}
public actor Counter {
    private var count: Int = 0
    private func bump() { count += 1 }
    public func read() -> Int { count }
}
public final class Leaf {
    public func run() -> Int { 1 }
}
"#,
        )
        .unwrap();
        let d_actor = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
        assert_ne!(
            d_base, d_actor,
            "adding private method to actor MUST invalidate supplement"
        );
    }

    #[test]
    fn abi_supplement_closes_all_four_p0_holes_and_bodyless_spi_attrs() {
        let td = tempfile::tempdir().unwrap();
        let f = td.path().join("Holes.swift");

        // Hole 1: nested string literal inside interpolation `"\(")")"` must not flip polarity!
        fs::write(
            &f,
            r##"
public func tricky() -> String {
    let a = "\(")")"
    let b = #"raw \#(")") end"#
    return a + b
}
@inlinable public func afterTricky() -> Int { return 10 }
"##,
        )
        .unwrap();
        let d_str1 = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
        fs::write(
            &f,
            r##"
public func tricky() -> String {
    let a = "\(")")"
    let b = #"raw \#(")") end"#
    return a + b
}
@inlinable public func afterTricky() -> Int { return 99 }
"##,
        )
        .unwrap();
        let d_str2 = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
        assert_ne!(
            d_str1, d_str2,
            "nested string literal inside interpolation must not swallow subsequent @inlinable decl"
        );

        // Hole 2: `@objc` enum raw values!
        fs::write(
            &f,
            "@objc public enum ObjcRawE: Int {\n    case a = 1\n    public func label() -> Int { 1 }\n}\n",
        )
        .unwrap();
        let d_enum1 = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
        fs::write(
            &f,
            "@objc public enum ObjcRawE: Int {\n    case a = 1\n    public func label() -> Int { 2 }\n}\n",
        )
        .unwrap();
        let d_enum_body = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
        assert_eq!(
            d_enum1, d_enum_body,
            "method body edit inside @objc enum should still prune"
        );
        fs::write(
            &f,
            "@objc public enum ObjcRawE: Int {\n    case a = 200\n    public func label() -> Int { 1 }\n}\n",
        )
        .unwrap();
        let d_enum2 = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
        assert_ne!(
            d_enum1, d_enum2,
            "@objc enum raw-value edit MUST invalidate supplement"
        );

        // Hole 3: `#isolation` and compound magic default args (`= "\(#file)"`, `= (#file, #line)`)!
        fs::write(
            &f,
            r#"
public func logStr(_ s: String = "\(#file)") {}
public func logTuple(_ loc: (String, Int) = (#file, #line)) {}
public func runIso(isolation: isolated (any Actor)? = #isolation) {}
"#,
        )
        .unwrap();
        let d_mag0 = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
        fs::write(
            &f,
            r#"
public func logStr(_ s: String = "fixed") {}
public func logTuple(_ loc: (String, Int) = (#file, #line)) {}
public func runIso(isolation: isolated (any Actor)? = #isolation) {}
"#,
        )
        .unwrap();
        let d_mag1 = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
        assert_ne!(
            d_mag0, d_mag1,
            "compound = \"\\(#file)\" default edit MUST invalidate"
        );

        fs::write(
            &f,
            r#"
public func logStr(_ s: String = "\(#file)") {}
public func logTuple(_ loc: (String, Int) = (#fileID, #line)) {}
public func runIso(isolation: isolated (any Actor)? = #isolation) {}
"#,
        )
        .unwrap();
        let d_mag2 = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
        assert_ne!(
            d_mag0, d_mag2,
            "compound = (#file, #line) default edit MUST invalidate"
        );

        fs::write(
            &f,
            r#"
public func logStr(_ s: String = "\(#file)") {}
public func logTuple(_ loc: (String, Int) = (#file, #line)) {}
public func runIso(isolation: isolated (any Actor)? = nil) {}
"#,
        )
        .unwrap();
        let d_mag3 = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
        assert_ne!(d_mag0, d_mag3, "= #isolation -> = nil MUST invalidate");

        // Hole 4: `precedencegroup` + multiline `typealias` / `operator` / `macro` + `angle_depth`!
        fs::write(
            &f,
            r#"
precedencegroup CustomPrec {
    associativity: left
    higherThan: AdditionPrecedence
}
infix operator +++ :
    CustomPrec
public typealias Box =
    Result<
        Int,
        Error
    >
public macro MyMacro() =
    #externalMacro(module: "M", type: "T1")
"#,
        )
        .unwrap();
        let d_ml0 = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();

        fs::write(
            &f,
            r#"
precedencegroup CustomPrec {
    associativity: right
    higherThan: AdditionPrecedence
}
infix operator +++ :
    CustomPrec
public typealias Box =
    Result<
        Int,
        Error
    >
public macro MyMacro() =
    #externalMacro(module: "M", type: "T1")
"#,
        )
        .unwrap();
        let d_ml_prec = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
        assert_ne!(d_ml0, d_ml_prec, "precedencegroup edit MUST invalidate");

        fs::write(
            &f,
            r#"
precedencegroup CustomPrec {
    associativity: left
    higherThan: AdditionPrecedence
}
infix operator +++ :
    MultiplicationPrecedence
public typealias Box =
    Result<
        Int,
        Error
    >
public macro MyMacro() =
    #externalMacro(module: "M", type: "T1")
"#,
        )
        .unwrap();
        let d_ml_op = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
        assert_ne!(
            d_ml0, d_ml_op,
            "multiline operator RHS edit MUST invalidate"
        );

        fs::write(
            &f,
            r#"
precedencegroup CustomPrec {
    associativity: left
    higherThan: AdditionPrecedence
}
infix operator +++ :
    CustomPrec
public typealias Box =
    Result<
        String,
        Error
    >
public macro MyMacro() =
    #externalMacro(module: "M", type: "T1")
"#,
        )
        .unwrap();
        let d_ml_ta = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
        assert_ne!(
            d_ml0, d_ml_ta,
            "multiline generic typealias edit MUST invalidate"
        );

        fs::write(
            &f,
            r#"
precedencegroup CustomPrec {
    associativity: left
    higherThan: AdditionPrecedence
}
infix operator +++ :
    CustomPrec
public typealias Box =
    Result<
        Int,
        Error
    >
public macro MyMacro() =
    #externalMacro(module: "M", type: "T2")
"#,
        )
        .unwrap();
        let d_ml_mac = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
        assert_ne!(d_ml0, d_ml_mac, "multiline macro RHS edit MUST invalidate");

        // P2 #1: bodyless `@_spi` / `@_silgen_name` inside a type body must NOT consume enclosing `}`!
        fs::write(
            &f,
            r#"
public struct Config {
    @_spi(Internal) public let version = 1
    @_silgen_name("c_helper")
    public static func helper(_ x: Int) -> Int
}
"#,
        )
        .unwrap();
        let d_spi1 = extract_abi_erased_source_supplement(std::slice::from_ref(&f))
            .expect("bodyless @_spi / @_silgen_name inside type body must parse cleanly");
        fs::write(
            &f,
            r#"
public struct Config {
    @_spi(Internal) public let version = 2
    @_silgen_name("c_helper")
    public static func helper(_ x: Int) -> Int
}
"#,
        )
        .unwrap();
        let d_spi2 = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
        assert_ne!(
            d_spi1, d_spi2,
            "@_spi decl edit inside type body must invalidate"
        );
    }

    #[test]
    fn unparseable_sibling_falls_back_per_file_without_poisoning_module_abi_pruning() {
        let td = tempfile::tempdir().unwrap();
        let clean = td.path().join("Clean.swift");
        let odd = td.path().join("OddSyntax.swift");
        fs::write(&clean, "public func compute() -> Int { return 1 }\n").unwrap();
        // Deliberately unparseable by tree-sitter-swift (simulates newer Swift syntax).
        fs::write(&odd, "public func broken(@@@) -> Int { return 1 }\n").unwrap();
        let files = vec![clean.clone(), odd.clone()];

        let d0 = extract_abi_erased_source_supplement(&files)
            .expect("per-file raw fallback must keep module supplement valid");

        // Body-only edit in the cleanly-parsed sibling must leave the supplement unchanged!
        fs::write(&clean, "public func compute() -> Int { return 42 }\n").unwrap();
        let d_clean_body = extract_abi_erased_source_supplement(&files).unwrap();
        assert_eq!(
            d0, d_clean_body,
            "body-only edit in cleanly-parsed sibling must not be poisoned by an unrelated unparseable file"
        );

        // Any edit to the unparseable file MUST invalidate (fail-closed raw-byte hash).
        fs::write(&odd, "public func broken(@@@) -> Int { return 2 }\n").unwrap();
        let d_odd_edit = extract_abi_erased_source_supplement(&files).unwrap();
        assert_ne!(
            d0, d_odd_edit,
            "any edit to an unparseable file must fail closed and change the supplement digest"
        );
    }

    #[test]
    fn streaming_abi_parser_merkle_indexes_nested_types_and_ignores_source_locations() {
        let json_a = r#"{
            "ABIRoot": {
                "kind": "Root",
                "name": "BigMod",
                "children": [
                    {
                        "kind": "TypeDecl",
                        "name": "Outer",
                        "usr": "s:6BigMod5OuterV",
                        "filePath": "/wt1/Outer.swift",
                        "offset": 12,
                        "length": 99,
                        "children": [
                            {
                                "kind": "TypeDecl",
                                "name": "Inner",
                                "usr": "s:6BigMod5OuterV5InnerV",
                                "children": [
                                    {"kind": "Function", "name": "run", "usr": "s:6BigMod5OuterV5InnerV3runyyF"}
                                ]
                            }
                        ]
                    }
                ]
            },
            "ConstValues": [{"filePath": "/wt1/a.swift", "offset": 1}]
        }"#;
        let json_b = r#"{
            "ConstValues": [{"filePath": "/wt2/a.swift", "offset": 999}],
            "ABIRoot": {
                "children": [
                    {
                        "length": 400,
                        "offset": 55,
                        "filePath": "/wt2/Outer.swift",
                        "children": [
                            {
                                "children": [
                                    {"usr": "s:6BigMod5OuterV5InnerV3runyyF", "name": "run", "kind": "Function"}
                                ],
                                "usr": "s:6BigMod5OuterV5InnerV",
                                "name": "Inner",
                                "kind": "TypeDecl"
                            }
                        ],
                        "usr": "s:6BigMod5OuterV",
                        "name": "Outer",
                        "kind": "TypeDecl"
                    }
                ],
                "name": "BigMod",
                "kind": "Root"
            }
        }"#;
        let a = parse_swift_abi_descriptor_str(json_a, "BigMod").unwrap();
        let b = parse_swift_abi_descriptor_str(json_b, "BigMod").unwrap();
        assert_eq!(a.canonical_abi_root_digest, b.canonical_abi_root_digest);
        assert_eq!(a.top_level_fps, b.top_level_fps);
        assert_eq!(a.nominal_fps, b.nominal_fps);
        assert_eq!(a.dynamic_member_fps, b.dynamic_member_fps);
        assert!(a.nominal_fps.contains_key("6BigMod5OuterV"));
        assert!(a.nominal_fps.contains_key("6BigMod5OuterV5InnerV"));
        assert!(a.dynamic_member_fps.contains_key("run"));
    }

    #[test]
    fn cst_incremental_diff_accepts_body_and_isolated_additive_and_fails_closed_on_traps() {
        let base = r#"
import Foundation

public struct Counter {
    public let step: Int
    public var doubled: Int {
        return step * 2
    }
    public func compute(_ x: Int) -> Int {
        return x + step
    }
}
"#;
        let s_base = extract_swift_file_cst_summary(base).unwrap();

        // 1. Pure function + explicitly-typed computed property body edit -> BodyOnly.
        let body_edit = r#"
import Foundation

public struct Counter {
    public let step: Int
    public var doubled: Int {
        let tmp = step + step
        return tmp
    }
    public func compute(_ x: Int) -> Int {
        let y = x + step + 1
        return y - 1
    }
}
"#;
        assert_eq!(
            diff_swift_file_cst(&s_base, &extract_swift_file_cst_summary(body_edit).unwrap()),
            SwiftFileCstDiff::BodyOnly
        );

        // 2. Appending an isolated unreferenced top-level enum (Scenario D marker) -> IsolatedAdditive.
        let marker_edit = format!(
            "{base}\npublic enum xcloomBenchOneLineEditMarker {{ public static let tag: String = \"xcloomBenchOneLineEditMarker\" }}\n"
        );
        assert_eq!(
            diff_swift_file_cst(
                &s_base,
                &extract_swift_file_cst_summary(&marker_edit).unwrap()
            ),
            SwiftFileCstDiff::IsolatedAdditive {
                added_names: vec!["xcloomBenchOneLineEditMarker".to_string()]
            }
        );

        // 3. Opaque return type (`some Equatable`) body edit MUST fail closed!
        let opaque_a = "public func makeBox() -> some Equatable { return 1 }\n";
        let opaque_b = "public func makeBox() -> some Equatable { return \"one\" }\n";
        assert_eq!(
            diff_swift_file_cst(
                &extract_swift_file_cst_summary(opaque_a).unwrap(),
                &extract_swift_file_cst_summary(opaque_b).unwrap()
            ),
            SwiftFileCstDiff::UnsafeOrInterfaceChanged
        );

        // 4. `@inlinable` body edit MUST fail closed!
        let inl_a = "@inlinable public func fast(_ x: Int) -> Int { return x + 1 }\n";
        let inl_b = "@inlinable public func fast(_ x: Int) -> Int { return x + 2 }\n";
        assert_eq!(
            diff_swift_file_cst(
                &extract_swift_file_cst_summary(inl_a).unwrap(),
                &extract_swift_file_cst_summary(inl_b).unwrap()
            ),
            SwiftFileCstDiff::UnsafeOrInterfaceChanged
        );

        // 5. Inferred property type edit (`let v = 1` -> `let v = 1.0`) MUST fail closed!
        let inf_a = "public let v = 1\n";
        let inf_b = "public let v = 1.0\n";
        assert_eq!(
            diff_swift_file_cst(
                &extract_swift_file_cst_summary(inf_a).unwrap(),
                &extract_swift_file_cst_summary(inf_b).unwrap()
            ),
            SwiftFileCstDiff::UnsafeOrInterfaceChanged
        );

        // 6. Default argument value edit MUST fail closed!
        let def_a = "public func f(x: Int = 1) -> Int { return x }\n";
        let def_b = "public func f(x: Int = 2) -> Int { return x }\n";
        assert_eq!(
            diff_swift_file_cst(
                &extract_swift_file_cst_summary(def_a).unwrap(),
                &extract_swift_file_cst_summary(def_b).unwrap()
            ),
            SwiftFileCstDiff::UnsafeOrInterfaceChanged
        );

        // 7. Adding `@objc`, protocol conformance, `extension`, or stored property MUST fail closed!
        for bad_add in [
            format!("{base}\n@objc public class ObjCThing: NSObject {{}}\n"),
            format!("{base}\npublic struct NewConforming: Equatable {{}}\n"),
            format!("{base}\nextension Counter {{ public func extra() {{}} }}\n"),
            base.replace(
                "public let step: Int",
                "public let step: Int\n    public let extra: Int",
            ),
        ] {
            assert_eq!(
                diff_swift_file_cst(&s_base, &extract_swift_file_cst_summary(&bad_add).unwrap()),
                SwiftFileCstDiff::UnsafeOrInterfaceChanged,
                "expected fail-closed for:\n{bad_add}"
            );
        }

        // 8. Syntax error MUST return None (fail closed).
        assert!(extract_swift_file_cst_summary("public func broken( {").is_none());

        // 9. Top-level `#if ... #else ... #endif` allows body edits inside branches and isolated
        //    additive decls after `#endif`, while failing closed on adding a decl inside `#if`.
        let cond_base = r#"
import Foundation
#if TEST
@main class MockApp { func run() -> Bool { true } }
#else
@main class RealApp { func run() -> Bool { true } }
#endif
"#;
        let cond_body = cond_base.replace(
            "RealApp { func run() -> Bool { true }",
            "RealApp { func run() -> Bool { let ok = true; return ok }",
        );
        let cond_after = format!("{cond_base}\npublic enum PostEndifMarker {{ public static let tag: String = \"ok\" }}\n");
        let cond_inside = cond_base.replace("#endif", "public enum InsideIfMarker {}\n#endif");
        let s_cond = extract_swift_file_cst_summary(cond_base).unwrap();
        assert_eq!(
            diff_swift_file_cst(
                &s_cond,
                &extract_swift_file_cst_summary(&cond_body).unwrap()
            ),
            SwiftFileCstDiff::BodyOnly
        );
        assert_eq!(
            diff_swift_file_cst(
                &s_cond,
                &extract_swift_file_cst_summary(&cond_after).unwrap()
            ),
            SwiftFileCstDiff::IsolatedAdditive {
                added_names: vec!["PostEndifMarker".to_string()]
            }
        );
        assert_eq!(
            diff_swift_file_cst(
                &s_cond,
                &extract_swift_file_cst_summary(&cond_inside).unwrap()
            ),
            SwiftFileCstDiff::UnsafeOrInterfaceChanged
        );
    }

    #[test]
    fn abi_supplement_and_cst_diff_catch_private_stored_props_state_and_non_objc_enums() {
        let td = tempfile::tempdir().unwrap();
        let f = td.path().join("ScreenView.swift");
        let base = r#"
import SwiftUI

struct ScreenView: View {
    @State private var flag = false
    private var step: Int = 0 {
        didSet { let _ = oldValue }
    }
    var body: some View {
        Text(flag ? "on" : "off")
    }
    func helper(_ x: Int) -> Int {
        return x + step
    }
}

final class CacheBox {
    private var entries: Int = 0
    func reset() { entries = 0 }
}

enum Tab {
    case first
    case second(String)
}
"#;
        fs::write(&f, base).unwrap();
        let d_base = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
        let cst_base = extract_swift_file_cst_summary(base).unwrap();

        // Body-only edit inside `var body: some View` and `func helper` preserves ABI supplement.
        let view_body_edit = base
            .replace("Text(flag ? \"on\" : \"off\")", "Text(\"updated\")")
            .replace("return x + step", "return x + step + 1");
        fs::write(&f, &view_body_edit).unwrap();
        let d_view_body = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
        assert_eq!(
            d_base, d_view_body,
            "body-only edit in View.body / func helper must preserve supplement digest"
        );

        // Adding `@State private var`, changing inferred literal type, adding `final class`
        // `private var`, or reordering `enum Tab` MUST invalidate BOTH supplement AND CST diff!
        for (label, mutated) in [
            (
                "add @State private var",
                base.replace(
                    "@State private var flag = false",
                    "@State private var flag = false\n    @State private var detail: String = \"\"",
                ),
            ),
            (
                "change inferred @State type",
                base.replace(
                    "@State private var flag = false",
                    "@State private var flag = 0.0",
                ),
            ),
            (
                "add final class private var",
                base.replace(
                    "private var entries: Int = 0",
                    "private var entries: Int = 0\n    private var tag: String = \"t\"",
                ),
            ),
            (
                "reorder non-@objc enum cases",
                base.replace(
                    "case first\n    case second(String)",
                    "case second(String)\n    case first",
                ),
            ),
            (
                "toggle didSet stored var to computed getter",
                base.replace(
                    "private var step: Int = 0 {\n        didSet { let _ = oldValue }\n    }",
                    "private var step: Int {\n        get { return 0 }\n    }",
                ),
            ),
        ] {
            fs::write(&f, &mutated).unwrap();
            let d_mut = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
            assert_ne!(d_base, d_mut, "ABI supplement MUST invalidate for: {label}");
            let cst_mut = extract_swift_file_cst_summary(&mutated).unwrap();
            assert_eq!(
                diff_swift_file_cst(&cst_base, &cst_mut),
                SwiftFileCstDiff::UnsafeOrInterfaceChanged,
                "CST fast-path diff MUST fail closed for: {label}"
            );
        }

        // Top-level tuple destructuring (`let (a, b) = (1, 2)`) MUST NOT classify as
        // `IsolatedAdditive` (would drop the second identifier `b` from the disjointness check!).
        let tuple_add = format!("{base}\npublic let (tupleA, tupleB) = (1, 2)\n");
        let cst_tuple = extract_swift_file_cst_summary(&tuple_add).unwrap();
        assert_eq!(
            diff_swift_file_cst(&cst_base, &cst_tuple),
            SwiftFileCstDiff::UnsafeOrInterfaceChanged,
            "adding top-level tuple binding `let (a, b) = (1, 2)` MUST fail closed"
        );
    }
}
