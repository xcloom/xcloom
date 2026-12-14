//! Pure-Rust Swift `.swiftdeps` LLVM bitcode (`DEPS`) parser and symbol-dependency digesting.

use super::super::swift_abi::ParsedSwiftAbiDescriptor;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

// --- Pure-Rust Swift `.swiftdeps` LLVM Bitcode (`DEPS`) Parser ---

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(in crate::direct_macos) struct SwiftFileDeps {
    pub(in crate::direct_macos) depends_top_level: BTreeSet<String>,
    pub(in crate::direct_macos) depends_nominal: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(in crate::direct_macos) depends_member: BTreeSet<(String, String)>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(in crate::direct_macos) depends_dynamic: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(in crate::direct_macos) provides_top_level: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(in crate::direct_macos) provides_nominal: BTreeSet<String>,
}

struct BitReader<'a> {
    bytes: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, bit_pos: 0 }
    }

    fn remaining_bits(&self) -> usize {
        self.bytes
            .len()
            .saturating_mul(8)
            .saturating_sub(self.bit_pos)
    }

    fn read_bits(&mut self, n: usize) -> Option<u64> {
        if n > 64 || self.remaining_bits() < n {
            return None;
        }
        let mut val = 0u64;
        for i in 0..n {
            let byte = self.bytes[self.bit_pos / 8];
            let bit = ((byte >> (self.bit_pos % 8)) & 1) as u64;
            val |= bit << i;
            self.bit_pos += 1;
        }
        Some(val)
    }

    fn read_vbr(&mut self, width: usize) -> Option<u64> {
        if !(2..=32).contains(&width) {
            return None;
        }
        let mask = (1u64 << (width - 1)) - 1;
        let cont = 1u64 << (width - 1);
        let mut val = 0u64;
        let mut shift = 0usize;
        loop {
            let chunk = self.read_bits(width)?;
            if shift >= 64 {
                return None;
            }
            val |= (chunk & mask).wrapping_shl(shift as u32);
            if (chunk & cont) == 0 {
                return Some(val);
            }
            shift += width - 1;
        }
    }

    fn align32(&mut self) -> Option<()> {
        let rem = self.bit_pos % 32;
        if rem != 0 {
            let skip = 32 - rem;
            if self.remaining_bits() < skip {
                return None;
            }
            self.bit_pos += skip;
        }
        Some(())
    }

    fn read_blob(&mut self) -> Option<&'a [u8]> {
        let len = self.read_vbr(6)? as usize;
        self.align32()?;
        let start = self.bit_pos / 8;
        let end = start.checked_add(len)?;
        if end > self.bytes.len() {
            return None;
        }
        self.bit_pos = end * 8;
        self.align32()?;
        Some(&self.bytes[start..end])
    }
}

#[derive(Debug, Clone)]
enum BcOp {
    Literal(u64),
    Fixed(usize),
    Vbr(usize),
    Array(Box<BcOp>),
    Char6,
    Blob,
}

#[derive(Debug, Clone)]
enum BcVal {
    Int(u64),
    Bytes(Vec<u8>),
    Array(Vec<BcVal>),
}

impl BcVal {
    fn as_u64(&self) -> Option<u64> {
        match self {
            BcVal::Int(v) => Some(*v),
            _ => None,
        }
    }

    fn as_utf8(&self) -> Option<String> {
        match self {
            BcVal::Bytes(b) => String::from_utf8(b.clone()).ok(),
            BcVal::Array(arr) => {
                let mut bytes = Vec::with_capacity(arr.len());
                for item in arr {
                    let v = item.as_u64()?;
                    bytes.push(u8::try_from(v).ok()?);
                }
                String::from_utf8(bytes).ok()
            }
            BcVal::Int(_) => None,
        }
    }
}

const CHAR6_TABLE: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._";

fn read_bc_operand(op: &BcOp, br: &mut BitReader<'_>) -> Option<BcVal> {
    match op {
        BcOp::Literal(v) => Some(BcVal::Int(*v)),
        BcOp::Fixed(w) => Some(BcVal::Int(br.read_bits(*w)?)),
        BcOp::Vbr(w) => Some(BcVal::Int(br.read_vbr(*w)?)),
        BcOp::Char6 => {
            let idx = br.read_bits(6)? as usize;
            Some(BcVal::Int(*CHAR6_TABLE.get(idx)? as u64))
        }
        BcOp::Blob => Some(BcVal::Bytes(br.read_blob()?.to_vec())),
        BcOp::Array(elem_op) => {
            let count = br.read_vbr(6)? as usize;
            if count > 4 * 1024 * 1024 {
                return None;
            }
            let mut vals = Vec::with_capacity(count);
            for _ in 0..count {
                vals.push(read_bc_operand(elem_op, br)?);
            }
            Some(BcVal::Array(vals))
        }
    }
}

fn read_define_abbrev(br: &mut BitReader<'_>) -> Option<Vec<BcOp>> {
    let num_ops = br.read_vbr(5)? as usize;
    let mut raw = Vec::with_capacity(num_ops);
    for _ in 0..num_ops {
        let is_lit = br.read_bits(1)?;
        if is_lit == 1 {
            raw.push((0u64, br.read_vbr(8)?));
        } else {
            let enc = br.read_bits(3)?;
            let param = match enc {
                1 | 2 => br.read_vbr(5)?,
                3..=5 => 0,
                _ => return None,
            };
            raw.push((enc, param));
        }
    }
    let mut folded = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        let (enc, param) = raw[i];
        let op = match enc {
            0 => BcOp::Literal(param),
            1 => BcOp::Fixed(param as usize),
            2 => BcOp::Vbr(param as usize),
            3 => {
                let &(ne, np) = raw.get(i + 1)?;
                i += 1;
                let inner = match ne {
                    0 => BcOp::Literal(np),
                    1 => BcOp::Fixed(np as usize),
                    2 => BcOp::Vbr(np as usize),
                    4 => BcOp::Char6,
                    _ => return None,
                };
                BcOp::Array(Box::new(inner))
            }
            4 => BcOp::Char6,
            5 => BcOp::Blob,
            _ => return None,
        };
        folded.push(op);
        i += 1;
    }
    Some(folded)
}

/// Parse a Swift compiler fine-grained reference dependency file (`.swiftdeps`, magic `DEPS`).
///
/// Fails closed (returns `None`) if the bitcode is malformed, uses an unknown schema, or contains
/// zero dependency graph nodes.
pub(in crate::direct_macos) fn parse_swiftdeps_bitcode(bytes: &[u8]) -> Option<SwiftFileDeps> {
    if bytes.len() < 8 || &bytes[..4] != b"DEPS" {
        return None;
    }
    let mut br = BitReader::new(&bytes[4..]);
    let mut block_abbrevs: BTreeMap<u64, Vec<Vec<BcOp>>> = BTreeMap::new();
    let mut active_abbrevs: Vec<Vec<Vec<BcOp>>> = vec![Vec::new()];
    let mut code_widths: Vec<usize> = vec![2];
    let mut block_stack: Vec<u64> = Vec::new();
    let mut blockinfo_target_bid: Option<u64> = None;

    // 1-indexed identifier table matching Swift's FineGrainedDependencyFormat (`0` = empty string).
    let mut idents: Vec<String> = vec![String::new()];
    let mut raw_nodes: Vec<(u64, usize, usize, u64)> = Vec::new();

    while br.remaining_bits() >= *code_widths.last()? {
        let cw = *code_widths.last()?;
        let cid = br.read_bits(cw)?;
        match cid {
            0 => {
                // END_BLOCK
                br.align32()?;
                let closed = block_stack.pop()?;
                if closed == 0 {
                    blockinfo_target_bid = None;
                }
                code_widths.pop()?;
                active_abbrevs.pop()?;
            }
            1 => {
                // ENTER_SUBBLOCK
                let bid = br.read_vbr(8)?;
                let new_cw = br.read_vbr(4)? as usize;
                if new_cw == 0 || new_cw > 32 {
                    return None;
                }
                br.align32()?;
                let _block_words = br.read_bits(32)?;
                block_stack.push(bid);
                code_widths.push(new_cw);
                let inherited = block_abbrevs.get(&bid).cloned().unwrap_or_default();
                active_abbrevs.push(inherited);
            }
            2 => {
                // DEFINE_ABBREV
                let abbrev = read_define_abbrev(&mut br)?;
                if block_stack.last().copied() == Some(0) {
                    if let Some(target_bid) = blockinfo_target_bid {
                        block_abbrevs.entry(target_bid).or_default().push(abbrev);
                    }
                } else {
                    active_abbrevs.last_mut()?.push(abbrev);
                }
            }
            3 => {
                // UNABBREV_RECORD
                let code = br.read_vbr(6)?;
                let n = br.read_vbr(6)? as usize;
                let mut vals = Vec::with_capacity(n);
                for _ in 0..n {
                    vals.push(br.read_vbr(6)?);
                }
                if block_stack.last().copied() == Some(0) {
                    if code == 1 && !vals.is_empty() {
                        blockinfo_target_bid = Some(vals[0]);
                    }
                } else if block_stack.last().copied() == Some(8) {
                    if code == 2 && vals.len() >= 5 {
                        raw_nodes.push((vals[0], vals[2] as usize, vals[3] as usize, vals[4]));
                    } else if code == 5 {
                        let bytes_vec: Option<Vec<u8>> =
                            vals.iter().map(|&v| u8::try_from(v).ok()).collect();
                        idents.push(String::from_utf8(bytes_vec?).ok()?);
                    }
                }
            }
            abbrev_id => {
                let idx = (abbrev_id as usize).checked_sub(4)?;
                let ops = active_abbrevs.last()?.get(idx)?.clone();
                let mut vals = Vec::with_capacity(ops.len());
                for op in &ops {
                    vals.push(read_bc_operand(op, &mut br)?);
                }
                if block_stack.last().copied() == Some(8) && !vals.is_empty() {
                    let code = vals[0].as_u64()?;
                    match code {
                        // IDENTIFIER_NODE
                        5 => {
                            let s = vals.get(1)?.as_utf8()?;
                            idents.push(s);
                        }
                        // SOURCE_FILE_DEP_GRAPH_NODE: [code, kind, aspect, ctx_idx, name_idx, is_provides]
                        2 => {
                            let kind = vals.get(1)?.as_u64()?;
                            let ctx_idx = vals.get(3)?.as_u64()? as usize;
                            let name_idx = vals.get(4)?.as_u64()? as usize;
                            let is_provides = vals.get(5)?.as_u64()?;
                            raw_nodes.push((kind, ctx_idx, name_idx, is_provides));
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    if raw_nodes.is_empty() {
        return None;
    }

    let mut deps = SwiftFileDeps::default();
    for (kind, ctx_idx, name_idx, is_provides) in raw_nodes {
        let ctx = idents.get(ctx_idx)?.as_str();
        let name = idents.get(name_idx)?.as_str();
        if is_provides == 0 {
            match kind {
                // topLevel
                0 if !name.is_empty() => {
                    deps.depends_top_level.insert(name.to_string());
                }
                // nominal / potentialMember
                1 | 2 if !ctx.is_empty() => {
                    deps.depends_nominal.insert(ctx.to_string());
                }
                // member: `compute_swift_dep_symbols_digest` hashes the owning nominal type's
                // full `ABIRoot` subtree (`abi.nominal_fps.get(ctx)`), which is already tracked
                // via `depends_nominal`. Recording `ctx` once avoids serializing 20k+ redundant
                // external SDK `(ctx, member)` pairs (>1 MB JSON per Swift file).
                3 if !ctx.is_empty() => {
                    deps.depends_nominal.insert(ctx.to_string());
                }
                // dynamicLookup
                4 if !name.is_empty() => {
                    deps.depends_dynamic.insert(name.to_string());
                }
                _ => {}
            }
        } else {
            match kind {
                0 if !name.is_empty() => {
                    deps.provides_top_level.insert(name.to_string());
                }
                1 | 2 if !ctx.is_empty() => {
                    deps.provides_nominal.insert(ctx.to_string());
                }
                _ => {}
            }
        }
    }
    Some(deps)
}

/// Compute a digest over the current `ABIRoot` fingerprints of every symbol listed in `deps`.
///
/// Absent symbols hash as `[0u8]` while present symbols hash as `[1u8] || fp`, so adding a new
/// sibling declaration that shadows an external/stdlib symbol (e.g. a custom `+` operator or
/// `extension Int`) always changes the digest and forces recompilation.
pub(in crate::direct_macos) fn compute_swift_dep_symbols_digest(
    deps: &SwiftFileDeps,
    abi: &ParsedSwiftAbiDescriptor,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"xcloom-swift-dep-syms-v1\0");

    h.update(b"TL\0");
    h.update((deps.depends_top_level.len() as u64).to_le_bytes());
    for name in &deps.depends_top_level {
        h.update(name.as_bytes());
        h.update(b"\0");
        if let Some(fp) = abi.top_level_fps.get(name) {
            h.update([1u8]);
            h.update(fp);
        } else {
            h.update([0u8]);
        }
    }

    h.update(b"NM\0");
    h.update((deps.depends_nominal.len() as u64).to_le_bytes());
    for ctx in &deps.depends_nominal {
        h.update(ctx.as_bytes());
        h.update(b"\0");
        if let Some(fp) = abi.nominal_fps.get(ctx) {
            h.update([1u8]);
            h.update(fp);
        } else {
            h.update([0u8]);
        }
    }

    h.update(b"MB\0");
    h.update((deps.depends_member.len() as u64).to_le_bytes());
    for (ctx, mem) in &deps.depends_member {
        h.update(ctx.as_bytes());
        h.update(b"\0");
        h.update(mem.as_bytes());
        h.update(b"\0");
        if let Some(fp) = abi.nominal_fps.get(ctx) {
            h.update([1u8]);
            h.update(fp);
        } else {
            h.update([0u8]);
        }
    }

    h.update(b"DY\0");
    h.update((deps.depends_dynamic.len() as u64).to_le_bytes());
    for name in &deps.depends_dynamic {
        h.update(name.as_bytes());
        h.update(b"\0");
        if let Some(fp) = abi.dynamic_member_fps.get(name) {
            h.update([1u8]);
            h.update(fp);
        } else {
            h.update([0u8]);
        }
    }

    h.finalize().into()
}
