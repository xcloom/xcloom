use anyhow::{bail, Result};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};

const BOM_MAGIC: &[u8; 8] = b"BOMStore";
const BOM_HEADER_PADDED_LEN: usize = 512;
const TREE_MAGIC: &[u8; 4] = b"tree";
const MAX_TREE_NODE_ENTRIES: usize = 200;
const MAX_TREE_DEPTH: usize = 32;
const MAX_TREE_ITEMS: usize = 1_000_000;
const MAX_BLOCK_TABLE_ENTRIES: usize = 2_000_000;

/// Split `total` items into balanced chunks where every chunk is `<= max_chunk`
/// and no trailing singleton (`1`) chunk is ever produced when `total > 1`.
fn balanced_chunk_sizes(total: usize, max_chunk: usize) -> Vec<usize> {
    if total == 0 {
        return Vec::new();
    }
    if total <= max_chunk {
        return vec![total];
    }
    let mut sizes = Vec::new();
    let mut rem = total;
    while rem > 0 {
        if rem <= max_chunk {
            sizes.push(rem);
            break;
        }
        if rem - max_chunk == 1 {
            let half = rem / 2;
            sizes.push(rem - half);
            sizes.push(half);
            break;
        }
        sizes.push(max_chunk);
        rem -= max_chunk;
    }
    sizes
}

fn align16(len: usize) -> usize {
    (len + 15) & !15
}

/// Pure-Rust Apple `BOMStore` (`Assets.car` container) writer (Big-Endian).
#[derive(Default)]
pub struct BomBuilder {
    blocks: Vec<Option<Vec<u8>>>,
    vars: Vec<(String, u32)>,
}

impl BomBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reserve a 1-based block slot whose bytes will be populated via [`Self::set_block`].
    pub fn reserve_block(&mut self) -> u32 {
        self.blocks.push(None);
        self.blocks.len() as u32
    }

    /// Populate a previously reserved 1-based block slot.
    pub fn set_block(&mut self, block_index: u32, data: Vec<u8>) {
        let slot = (block_index as usize)
            .checked_sub(1)
            .expect("BOM block indices are 1-based");
        self.blocks[slot] = Some(data);
    }

    /// Allocate a 1-based block containing `data`.
    pub fn add_block(&mut self, data: Vec<u8>) -> u32 {
        let idx = self.reserve_block();
        self.set_block(idx, data);
        idx
    }

    /// Register a named BOM variable pointing to `block_index`.
    pub fn add_var(&mut self, name: impl Into<String>, block_index: u32) {
        self.vars.push((name.into(), block_index));
    }

    /// Build a sorted BOM B+Tree (`tree`) and return the header block index.
    /// Automatically splits leaf and internal nodes around 200 entries so catalogs
    /// with 10,000+ assets scale cleanly across multi-level B+Trees.
    pub fn add_tree(&mut self, mut entries: Vec<(Vec<u8>, Vec<u8>)>, node_size: u32) -> u32 {
        let effective_node_size = node_size.max(64);
        let max_node_entries = (((effective_node_size as usize).saturating_sub(16)) / 8)
            .clamp(2, MAX_TREE_NODE_ENTRIES);
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        // Deduplicate identical raw keys while preserving the last entry.
        let mut deduped: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(entries.len());
        for (k, v) in entries {
            if let Some(last) = deduped.last_mut()
                && last.0 == k
            {
                last.1 = v;
                continue;
            }
            deduped.push((k, v));
        }

        let path_count = deduped.len() as u32;
        if deduped.is_empty() {
            // Apple's `Bom.framework` (`assetutil --info`, `CoreUI`) rejects a tree header with
            // `root_block_idx == 0` (`BOMStorageCopyFromBlock: !bid`). Allocate a valid empty leaf
            // root node block (`is_leaf = 1, count = 0, forward = 0, backward = 0`).
            let cap = (effective_node_size as usize).max(12);
            let mut empty_leaf = vec![0u8; cap];
            empty_leaf[0..2].copy_from_slice(&1u16.to_be_bytes());
            let root_block_idx = self.add_block(empty_leaf);

            let mut hdr = Vec::with_capacity(29);
            hdr.extend_from_slice(TREE_MAGIC);
            hdr.extend_from_slice(&1u32.to_be_bytes());
            hdr.extend_from_slice(&root_block_idx.to_be_bytes());
            hdr.extend_from_slice(&effective_node_size.to_be_bytes());
            hdr.extend_from_slice(&0u32.to_be_bytes());
            hdr.push(0u8);
            hdr.extend_from_slice(&[0u8; 8]);
            return self.add_block(hdr);
        }

        // Allocate key & value blocks for all leaf items.
        let mut kv_blocks: Vec<(u32, u32)> = Vec::with_capacity(deduped.len());
        for (k, v) in deduped {
            let val_idx = self.add_block(v);
            let key_idx = self.add_block(k);
            kv_blocks.push((key_idx, val_idx));
        }

        // Build leaf nodes (`is_leaf = 1`).
        let leaf_sizes = balanced_chunk_sizes(kv_blocks.len(), max_node_entries);
        let leaf_ids: Vec<u32> = (0..leaf_sizes.len())
            .map(|_| self.reserve_block())
            .collect();

        // `(node_block_idx, max_key_block_idx)`
        let mut current_level: Vec<(u32, u32)> = Vec::with_capacity(leaf_sizes.len());
        let mut cursor = 0usize;
        for (i, &chunk_len) in leaf_sizes.iter().enumerate() {
            let slice = &kv_blocks[cursor..cursor + chunk_len];
            cursor += chunk_len;

            let forward = leaf_ids.get(i + 1).copied().unwrap_or(0);
            let backward = i.checked_sub(1).map(|p| leaf_ids[p]).unwrap_or(0);

            let needed = 12 + slice.len() * 8;
            let cap = (effective_node_size as usize).max(needed);
            let mut node = Vec::with_capacity(cap);
            node.extend_from_slice(&1u16.to_be_bytes());
            node.extend_from_slice(&(slice.len() as u16).to_be_bytes());
            node.extend_from_slice(&forward.to_be_bytes());
            node.extend_from_slice(&backward.to_be_bytes());
            for &(key_idx, val_idx) in slice {
                node.extend_from_slice(&val_idx.to_be_bytes());
                node.extend_from_slice(&key_idx.to_be_bytes());
            }
            if node.len() < cap {
                node.resize(cap, 0);
            }
            self.set_block(leaf_ids[i], node);
            let max_key_idx = slice.last().expect("non-empty leaf chunk").0;
            current_level.push((leaf_ids[i], max_key_idx));
        }

        // Build internal B+Tree levels (`is_leaf = 0`) until a single root remains.
        while current_level.len() > 1 {
            let group_sizes = balanced_chunk_sizes(current_level.len(), max_node_entries);
            let parent_ids: Vec<u32> = (0..group_sizes.len())
                .map(|_| self.reserve_block())
                .collect();
            let mut next_level: Vec<(u32, u32)> = Vec::with_capacity(group_sizes.len());
            let mut pos = 0usize;

            for (i, &g_len) in group_sizes.iter().enumerate() {
                let children = &current_level[pos..pos + g_len];
                pos += g_len;
                debug_assert!(children.len() >= 2);

                let sep_count = children.len() - 1;
                let forward = parent_ids.get(i + 1).copied().unwrap_or(0);
                let backward = i.checked_sub(1).map(|p| parent_ids[p]).unwrap_or(0);

                let needed = 16 + sep_count * 8;
                let cap = (effective_node_size as usize).max(needed);
                let mut node = Vec::with_capacity(cap);
                node.extend_from_slice(&0u16.to_be_bytes());
                node.extend_from_slice(&(sep_count as u16).to_be_bytes());
                node.extend_from_slice(&forward.to_be_bytes());
                node.extend_from_slice(&backward.to_be_bytes());
                // Initial child[0] block index, followed by `sep_count` pairs of `(sep_key_idx, right_child_idx)`.
                // In Apple's `Bom.framework`, `sep_key[j]` is the maximum (last) key in `children[j]`.
                node.extend_from_slice(&children[0].0.to_be_bytes());
                for j in 0..sep_count {
                    let sep_key_idx = children[j].1;
                    let right_child_idx = children[j + 1].0;
                    node.extend_from_slice(&sep_key_idx.to_be_bytes());
                    node.extend_from_slice(&right_child_idx.to_be_bytes());
                }
                if node.len() < cap {
                    node.resize(cap, 0);
                }
                self.set_block(parent_ids[i], node);
                let max_key_idx = children.last().expect("non-empty internal chunk").1;
                next_level.push((parent_ids[i], max_key_idx));
            }

            current_level = next_level;
        }

        let root_block_idx = current_level[0].0;
        let mut hdr = Vec::with_capacity(29);
        hdr.extend_from_slice(TREE_MAGIC);
        hdr.extend_from_slice(&1u32.to_be_bytes());
        hdr.extend_from_slice(&root_block_idx.to_be_bytes());
        hdr.extend_from_slice(&effective_node_size.to_be_bytes());
        hdr.extend_from_slice(&path_count.to_be_bytes());
        hdr.push(0u8);
        hdr.extend_from_slice(&[0u8; 8]);
        self.add_block(hdr)
    }

    /// Build a sorted BOM B+Tree (`tree`) whose keys are inline 4-byte `u32` integers
    /// (`unknown = 1` in the tree header, as used by `CoreUI`'s `BITMAPKEYS` table).
    pub fn add_inline_u32_tree(&mut self, mut entries: Vec<(u32, Vec<u8>)>, node_size: u32) -> u32 {
        let effective_node_size = node_size.max(64);
        let max_node_entries = (((effective_node_size as usize).saturating_sub(16)) / 8)
            .clamp(2, MAX_TREE_NODE_ENTRIES);
        entries.sort_by_key(|a| a.0);
        let mut deduped: Vec<(u32, Vec<u8>)> = Vec::with_capacity(entries.len());
        for (k, v) in entries {
            if let Some(last) = deduped.last_mut()
                && last.0 == k
            {
                last.1 = v;
                continue;
            }
            deduped.push((k, v));
        }

        let path_count = deduped.len() as u32;
        if deduped.is_empty() {
            let cap = (effective_node_size as usize).max(12);
            let mut empty_leaf = vec![0u8; cap];
            empty_leaf[0..2].copy_from_slice(&1u16.to_be_bytes());
            let root_block_idx = self.add_block(empty_leaf);

            let mut hdr = Vec::with_capacity(29);
            hdr.extend_from_slice(TREE_MAGIC);
            hdr.extend_from_slice(&1u32.to_be_bytes());
            hdr.extend_from_slice(&root_block_idx.to_be_bytes());
            hdr.extend_from_slice(&effective_node_size.to_be_bytes());
            hdr.extend_from_slice(&0u32.to_be_bytes());
            hdr.push(1u8);
            hdr.extend_from_slice(&[0u8; 8]);
            return self.add_block(hdr);
        }

        let mut kv_blocks: Vec<(u32, u32)> = Vec::with_capacity(deduped.len());
        for (inline_key, v) in deduped {
            let val_idx = self.add_block(v);
            kv_blocks.push((inline_key, val_idx));
        }

        let leaf_sizes = balanced_chunk_sizes(kv_blocks.len(), max_node_entries);
        let leaf_ids: Vec<u32> = (0..leaf_sizes.len())
            .map(|_| self.reserve_block())
            .collect();
        let mut current_level: Vec<(u32, u32)> = Vec::with_capacity(leaf_sizes.len());
        let mut cursor = 0usize;

        for (i, &chunk_len) in leaf_sizes.iter().enumerate() {
            let slice = &kv_blocks[cursor..cursor + chunk_len];
            cursor += chunk_len;

            let forward = leaf_ids.get(i + 1).copied().unwrap_or(0);
            let backward = i.checked_sub(1).map(|p| leaf_ids[p]).unwrap_or(0);

            let needed = 12 + slice.len() * 8;
            let cap = (effective_node_size as usize).max(needed);
            let mut node = Vec::with_capacity(cap);
            node.extend_from_slice(&1u16.to_be_bytes());
            node.extend_from_slice(&(slice.len() as u16).to_be_bytes());
            node.extend_from_slice(&forward.to_be_bytes());
            node.extend_from_slice(&backward.to_be_bytes());
            for &(inline_key, val_idx) in slice {
                node.extend_from_slice(&val_idx.to_be_bytes());
                node.extend_from_slice(&inline_key.to_be_bytes());
            }
            if node.len() < cap {
                node.resize(cap, 0);
            }
            self.set_block(leaf_ids[i], node);
            let max_key = slice.last().expect("non-empty leaf chunk").0;
            current_level.push((leaf_ids[i], max_key));
        }

        while current_level.len() > 1 {
            let group_sizes = balanced_chunk_sizes(current_level.len(), max_node_entries);
            let parent_ids: Vec<u32> = (0..group_sizes.len())
                .map(|_| self.reserve_block())
                .collect();
            let mut next_level: Vec<(u32, u32)> = Vec::with_capacity(group_sizes.len());
            let mut pos = 0usize;

            for (i, &g_len) in group_sizes.iter().enumerate() {
                let children = &current_level[pos..pos + g_len];
                pos += g_len;
                let sep_count = children.len() - 1;
                let forward = parent_ids.get(i + 1).copied().unwrap_or(0);
                let backward = i.checked_sub(1).map(|p| parent_ids[p]).unwrap_or(0);

                let needed = 16 + sep_count * 8;
                let cap = (effective_node_size as usize).max(needed);
                let mut node = Vec::with_capacity(cap);
                node.extend_from_slice(&0u16.to_be_bytes());
                node.extend_from_slice(&(sep_count as u16).to_be_bytes());
                node.extend_from_slice(&forward.to_be_bytes());
                node.extend_from_slice(&backward.to_be_bytes());
                node.extend_from_slice(&children[0].0.to_be_bytes());
                for j in 0..sep_count {
                    node.extend_from_slice(&children[j].1.to_be_bytes());
                    node.extend_from_slice(&children[j + 1].0.to_be_bytes());
                }
                if node.len() < cap {
                    node.resize(cap, 0);
                }
                self.set_block(parent_ids[i], node);
                let max_key = children.last().expect("non-empty internal chunk").1;
                next_level.push((parent_ids[i], max_key));
            }
            current_level = next_level;
        }

        let root_block_idx = current_level[0].0;
        let mut hdr = Vec::with_capacity(29);
        hdr.extend_from_slice(TREE_MAGIC);
        hdr.extend_from_slice(&1u32.to_be_bytes());
        hdr.extend_from_slice(&root_block_idx.to_be_bytes());
        hdr.extend_from_slice(&effective_node_size.to_be_bytes());
        hdr.extend_from_slice(&path_count.to_be_bytes());
        hdr.push(1u8);
        hdr.extend_from_slice(&[0u8; 8]);
        self.add_block(hdr)
    }

    /// Serialize the complete Big-Endian `BOMStore` archive.
    pub fn finish(self) -> Result<Vec<u8>> {
        let num_blocks = self.blocks.len();
        let mut out = vec![0u8; BOM_HEADER_PADDED_LEN];
        let mut block_entries: Vec<(u32, u32)> = Vec::with_capacity(1 + num_blocks);
        block_entries.push((0, 0));

        for (i, opt_block) in self.blocks.into_iter().enumerate() {
            let Some(bytes) = opt_block else {
                bail!(
                    "BOMBuilder block {} was reserved but never populated",
                    i + 1
                );
            };
            let padded_pos = align16(out.len());
            if out.len() < padded_pos {
                out.resize(padded_pos, 0);
            }
            let addr = u32::try_from(out.len())
                .map_err(|_| anyhow::anyhow!("BOMStore exceeds 4 GiB offset limit"))?;
            let len = u32::try_from(bytes.len())
                .map_err(|_| anyhow::anyhow!("BOM block exceeds 4 GiB length limit"))?;
            out.extend_from_slice(&bytes);
            block_entries.push((addr, len));
        }

        // Write Vars Table (16-byte aligned).
        let vars_pos = align16(out.len());
        out.resize(vars_pos, 0);
        let vars_offset = u32::try_from(out.len())?;
        out.extend_from_slice(&(self.vars.len() as u32).to_be_bytes());
        for (name, block_idx) in &self.vars {
            let name_bytes = name.as_bytes();
            if name_bytes.len() > u8::MAX as usize {
                bail!("BOM variable name too long: {name}");
            }
            out.extend_from_slice(&block_idx.to_be_bytes());
            out.push(name_bytes.len() as u8);
            out.extend_from_slice(name_bytes);
        }
        let vars_length = u32::try_from(out.len() - vars_pos)?;

        // Write Block Index Table (16-byte aligned).
        let index_pos = align16(out.len());
        out.resize(index_pos, 0);
        let index_offset = u32::try_from(out.len())?;
        out.extend_from_slice(&(block_entries.len() as u32).to_be_bytes());
        for &(addr, len) in &block_entries {
            out.extend_from_slice(&addr.to_be_bytes());
            out.extend_from_slice(&len.to_be_bytes());
        }
        // Free-list count (`0u32`) + two `(0u32, 0u32)` sentinel entries (`20B`).
        out.extend_from_slice(&[0u8; 20]);
        let index_length = u32::try_from(out.len() - index_pos)?;

        // Populate 32-byte Big-Endian BOMStore header at offset 0.
        out[0..8].copy_from_slice(BOM_MAGIC);
        out[8..12].copy_from_slice(&1u32.to_be_bytes());
        out[12..16].copy_from_slice(&(num_blocks as u32).to_be_bytes());
        out[16..20].copy_from_slice(&index_offset.to_be_bytes());
        out[20..24].copy_from_slice(&index_length.to_be_bytes());
        out[24..28].copy_from_slice(&vars_offset.to_be_bytes());
        out[28..32].copy_from_slice(&vars_length.to_be_bytes());

        Ok(out)
    }
}

fn read_be_u16(data: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        data.get(off..off.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn read_be_u32(data: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_be_bytes(
        data.get(off..off.checked_add(4)?)?.try_into().ok()?,
    ))
}

pub type BomTreeEntry<'a> = (Cow<'a, [u8]>, &'a [u8]);

/// Zero-panic, bounds-checked streaming reader for Apple `BOMStore` (`Assets.car`) files.
pub struct BomReader<'a> {
    data: &'a [u8],
    pub version: u32,
    pub num_blocks: u32,
    blocks: Vec<(usize, usize)>,
    vars: BTreeMap<String, u32>,
}

impl<'a> BomReader<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        if data.len() < 32 || &data[0..8] != BOM_MAGIC {
            bail!("invalid BOMStore magic (expected 'BOMStore')");
        }
        let version = read_be_u32(data, 8).unwrap_or(0);
        let num_blocks = read_be_u32(data, 12).unwrap_or(0);
        let index_offset = read_be_u32(data, 16).unwrap_or(0) as usize;
        let _index_length = read_be_u32(data, 20).unwrap_or(0) as usize;
        let vars_offset = read_be_u32(data, 24).unwrap_or(0) as usize;
        let _vars_length = read_be_u32(data, 28).unwrap_or(0) as usize;

        let Some(table_count_raw) = read_be_u32(data, index_offset) else {
            bail!("truncated BOMStore index table header at offset {index_offset}");
        };
        let table_count = table_count_raw as usize;
        if table_count > MAX_BLOCK_TABLE_ENTRIES {
            bail!("BOMStore block table count {table_count} exceeds safety cap");
        }
        let table_bytes_end = index_offset
            .checked_add(4)
            .and_then(|v| v.checked_add(table_count.checked_mul(8)?))
            .ok_or_else(|| anyhow::anyhow!("BOMStore block table integer overflow"))?;
        if table_bytes_end > data.len() {
            bail!(
                "truncated BOMStore block table (needs {table_bytes_end}B, have {}B)",
                data.len()
            );
        }

        let mut blocks = Vec::with_capacity(table_count);
        for i in 0..table_count {
            let p = index_offset + 4 + i * 8;
            let addr = read_be_u32(data, p).unwrap_or(0) as usize;
            let len = read_be_u32(data, p + 4).unwrap_or(0) as usize;
            blocks.push((addr, len));
        }

        let Some(var_count_raw) = read_be_u32(data, vars_offset) else {
            bail!("truncated BOMStore vars table header at offset {vars_offset}");
        };
        let var_count = (var_count_raw as usize).min(4096);
        let mut vars = BTreeMap::new();
        let mut pos = vars_offset + 4;
        for _ in 0..var_count {
            let Some(block_idx) = read_be_u32(data, pos) else {
                break;
            };
            let Some(&name_len_u8) = data.get(pos + 4) else {
                break;
            };
            let name_len = name_len_u8 as usize;
            pos += 5;
            let Some(name_slice) = data.get(pos..pos + name_len) else {
                break;
            };
            pos += name_len;
            let name = String::from_utf8_lossy(name_slice).into_owned();
            vars.insert(name, block_idx);
        }

        Ok(Self {
            data,
            version,
            num_blocks,
            blocks,
            vars,
        })
    }

    pub fn block_bytes(&self, block_idx: u32) -> Option<&'a [u8]> {
        if block_idx == 0 {
            return None;
        }
        let &(addr, len) = self.blocks.get(block_idx as usize)?;
        if addr == 0 && len == 0 {
            return None;
        }
        self.data.get(addr..addr.checked_add(len)?)
    }

    pub fn var_block_index(&self, name: &str) -> Option<u32> {
        self.vars.get(name).copied()
    }

    pub fn var_bytes(&self, name: &str) -> Option<&'a [u8]> {
        self.block_bytes(self.var_block_index(name)?)
    }

    pub fn var_names(&self) -> impl Iterator<Item = &str> {
        self.vars.keys().map(String::as_str)
    }

    /// Walk a named BOM B+Tree (`tree`), supporting both single-leaf and multi-level internal nodes,
    /// as well as block-referenced (`unknown == 0`) and inline 4-byte (`unknown != 0`) keys.
    pub fn read_tree(&self, name: &str) -> Result<Vec<BomTreeEntry<'a>>> {
        let Some(th) = self.var_bytes(name) else {
            return Ok(Vec::new());
        };
        if th.len() < 20 || &th[0..4] != TREE_MAGIC {
            bail!("BOM variable '{name}' is not a valid B+Tree ('tree' magic missing)");
        }
        let root_idx = read_be_u32(th, 8).unwrap_or(0);
        let path_count = read_be_u32(th, 16).unwrap_or(0) as usize;
        let inline_keys = th.get(20).copied().unwrap_or(0) != 0;

        if root_idx == 0 || path_count == 0 {
            return Ok(Vec::new());
        }

        let mut out = Vec::with_capacity(path_count.min(16_384));
        let mut visited = HashSet::new();
        self.walk_node(root_idx, inline_keys, 0, &mut visited, &mut out);
        Ok(out)
    }

    fn walk_node(
        &self,
        node_idx: u32,
        inline_keys: bool,
        depth: usize,
        visited: &mut HashSet<u32>,
        out: &mut Vec<BomTreeEntry<'a>>,
    ) {
        if depth > MAX_TREE_DEPTH
            || out.len() >= MAX_TREE_ITEMS
            || node_idx == 0
            || !visited.insert(node_idx)
        {
            return;
        }
        let Some(node) = self.block_bytes(node_idx) else {
            return;
        };
        if node.len() < 12 {
            return;
        }
        let Some(is_leaf) = read_be_u16(node, 0) else {
            return;
        };
        let Some(count_u16) = read_be_u16(node, 2) else {
            return;
        };
        let count = count_u16 as usize;

        if is_leaf != 0 {
            for i in 0..count {
                if out.len() >= MAX_TREE_ITEMS {
                    break;
                }
                let p = 12 + i * 8;
                let (Some(val_idx), Some(key_raw)) =
                    (read_be_u32(node, p), read_be_u32(node, p + 4))
                else {
                    break;
                };
                let Some(val_slice) = self.block_bytes(val_idx) else {
                    continue;
                };
                if inline_keys {
                    out.push((Cow::Owned(key_raw.to_be_bytes().to_vec()), val_slice));
                } else if let Some(key_slice) = self.block_bytes(key_raw) {
                    out.push((Cow::Borrowed(key_slice), val_slice));
                }
            }
        } else {
            let Some(first_child) = read_be_u32(node, 12) else {
                return;
            };
            self.walk_node(first_child, inline_keys, depth + 1, visited, out);
            for i in 0..count {
                let p = 16 + i * 8;
                let Some(right_child) = read_be_u32(node, p + 4) else {
                    break;
                };
                self.walk_node(right_child, inline_keys, depth + 1, visited, out);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn assert_btree_roundtrip_count(count: usize) {
        let mut builder = BomBuilder::new();
        let mut entries = Vec::with_capacity(count);
        for i in (0..count).rev() {
            let k = format!("key_{i:06}").into_bytes();
            let v = (i as u32).to_le_bytes().to_vec();
            entries.push((k, v));
        }
        let tid = builder.add_tree(entries, 4096);
        builder.add_var("ITEMS", tid);
        let bytes = builder.finish().expect("finish BOMStore");

        let reader = BomReader::parse(&bytes).expect("parse BOMStore");
        let rows = reader.read_tree("ITEMS").expect("read_tree ITEMS");
        assert_eq!(rows.len(), count);
        for (idx, (k, v)) in rows.iter().enumerate() {
            assert_eq!(k.as_ref(), format!("key_{idx:06}").as_bytes());
            assert_eq!(*v, &(idx as u32).to_le_bytes());
        }
    }

    #[test]
    fn btree_split_boundary_0_entries() {
        assert_btree_roundtrip_count(0);

        // Verify 0-entry BOM trees (regular & inline u32) allocate a valid non-zero leaf root
        // block so Apple's `Bom.framework` (`assetutil --info`) never hits `!bid`.
        let mut builder = BomBuilder::new();
        let t_reg = builder.add_tree(Vec::new(), 4096);
        let t_u32 = builder.add_inline_u32_tree(Vec::new(), 1024);
        builder.add_var("EMPTY_REG", t_reg);
        builder.add_var("EMPTY_U32", t_u32);
        let bytes = builder.finish().unwrap();
        let reader = BomReader::parse(&bytes).unwrap();
        for name in ["EMPTY_REG", "EMPTY_U32"] {
            let hdr = reader.var_bytes(name).expect("tree header block");
            assert_eq!(&hdr[0..4], b"tree");
            let root_bid = read_be_u32(hdr, 8).unwrap();
            assert_ne!(root_bid, 0, "{name} root_block_idx must be non-zero");
            let root = reader.block_bytes(root_bid).expect("empty leaf root block");
            assert_eq!(read_be_u16(root, 0), Some(1), "{name} root must be a leaf");
            assert_eq!(
                read_be_u16(root, 2),
                Some(0),
                "{name} root must have 0 entries"
            );
            assert!(reader.read_tree(name).unwrap().is_empty());
        }
    }

    #[test]
    fn btree_split_boundary_1_entry() {
        assert_btree_roundtrip_count(1);
    }

    #[test]
    fn btree_split_boundary_2_entries() {
        assert_btree_roundtrip_count(2);
    }

    #[test]
    fn btree_split_boundary_199_entries() {
        assert_btree_roundtrip_count(199);
    }

    #[test]
    fn btree_split_boundary_200_entries() {
        assert_btree_roundtrip_count(200);
    }

    #[test]
    fn btree_split_boundary_201_entries() {
        assert_btree_roundtrip_count(201);
    }

    #[test]
    fn btree_split_boundary_399_entries() {
        assert_btree_roundtrip_count(399);
    }

    #[test]
    fn btree_split_boundary_400_entries() {
        assert_btree_roundtrip_count(400);
    }

    #[test]
    fn btree_split_boundary_401_entries() {
        assert_btree_roundtrip_count(401);
    }

    #[test]
    fn btree_split_boundary_650_entries() {
        assert_btree_roundtrip_count(650);
    }

    #[test]
    fn inline_u32_btree_split_boundaries_0_to_650() {
        for count in [0usize, 1, 2, 199, 200, 201, 399, 400, 401, 650] {
            let mut builder = BomBuilder::new();
            let entries: Vec<(u32, Vec<u8>)> = (0..count as u32)
                .rev()
                .map(|i| (i * 3 + 7, i.to_le_bytes().to_vec()))
                .collect();
            let tid = builder.add_inline_u32_tree(entries, 4096);
            builder.add_var("INLINE", tid);
            let raw = builder.finish().unwrap();
            let reader = BomReader::parse(&raw).unwrap();
            let rows = reader.read_tree("INLINE").unwrap();
            assert_eq!(rows.len(), count);
            for (idx, (k, v)) in rows.iter().enumerate() {
                let key_u32 = u32::from_be_bytes(k.as_ref().try_into().unwrap());
                assert_eq!(key_u32, (idx as u32) * 3 + 7);
                assert_eq!(*v, &(idx as u32).to_le_bytes());
            }
        }
    }

    #[test]
    fn balanced_chunk_sizes_never_emits_singleton_tail() {
        assert!(balanced_chunk_sizes(0, 200).is_empty());
        assert_eq!(balanced_chunk_sizes(1, 200), vec![1]);
        for total in 2..=810usize {
            let chunks = balanced_chunk_sizes(total, 200);
            let sum: usize = chunks.iter().sum();
            assert_eq!(sum, total);
            for &c in &chunks {
                assert!(
                    (2..=200).contains(&c),
                    "singleton or oversized chunk {c} for total={total}"
                );
            }
        }
    }

    #[test]
    fn bom_builder_rejects_unpopulated_reserved_block_and_long_var_name() {
        let mut b1 = BomBuilder::new();
        let _unused = b1.reserve_block();
        assert!(b1.finish().is_err());

        let mut b2 = BomBuilder::new();
        let blk = b2.add_block(vec![1, 2, 3]);
        b2.add_var("X".repeat(260), blk);
        assert!(b2.finish().is_err());
    }

    #[test]
    fn bom_reader_handles_cyclic_nodes_and_invalid_tree_magic_without_panic() {
        // Cyclic internal B+Tree node pointing back to itself (`node_idx == 1`)
        let mut b = BomBuilder::new();
        let cyclic_id = b.reserve_block();
        let mut node = Vec::new();
        node.extend_from_slice(&0u16.to_be_bytes()); // is_leaf = 0 (internal)
        node.extend_from_slice(&1u16.to_be_bytes()); // count = 1
        node.extend_from_slice(&0u32.to_be_bytes()); // forward
        node.extend_from_slice(&0u32.to_be_bytes()); // backward
        node.extend_from_slice(&cyclic_id.to_be_bytes()); // first_child = self!
        node.extend_from_slice(&cyclic_id.to_be_bytes()); // sep_key
        node.extend_from_slice(&cyclic_id.to_be_bytes()); // right_child = self!
        b.set_block(cyclic_id, node);

        let mut th = Vec::new();
        th.extend_from_slice(b"tree");
        th.extend_from_slice(&1u32.to_be_bytes());
        th.extend_from_slice(&cyclic_id.to_be_bytes());
        th.extend_from_slice(&64u32.to_be_bytes());
        th.extend_from_slice(&5u32.to_be_bytes());
        th.push(0u8);
        th.extend_from_slice(&[0u8; 8]);
        let th_id = b.add_block(th);
        b.add_var("CYCLIC", th_id);

        let not_tree = b.add_block(b"NOT_A_TREE_BLOCK_MAGIC!!".to_vec());
        b.add_var("BADTREE", not_tree);

        let raw = b.finish().unwrap();
        let reader = BomReader::parse(&raw).unwrap();
        // Cyclic walk terminates cleanly via `visited` set with 0 panics
        assert!(reader.read_tree("CYCLIC").unwrap().is_empty());
        // Missing var returns empty Vec
        assert!(reader.read_tree("MISSING_VAR").unwrap().is_empty());
        // Invalid magic errors cleanly
        assert!(reader.read_tree("BADTREE").is_err());
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 32,
            max_shrink_iters: 64,
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        #[test]
        fn proptest_bom_btree_sorted_dedup_roundtrip(
            pairs in prop::collection::vec(
                (
                    prop::collection::vec(any::<u8>(), 1..=24),
                    prop::collection::vec(any::<u8>(), 0..=32),
                ),
                0..=64,
            ),
            node_size in 64u32..=512u32,
        ) {
            // Expected sorted map where last value for an identical key wins
            let mut expected = BTreeMap::new();
            let mut sorted_input = pairs.clone();
            sorted_input.sort_by(|a, b| a.0.cmp(&b.0));
            for (k, v) in &sorted_input {
                expected.insert(k.clone(), v.clone());
            }

            let mut builder = BomBuilder::new();
            let tid = builder.add_tree(pairs, node_size);
            builder.add_var("T", tid);
            let raw = builder.finish().unwrap();
            prop_assert_eq!(&raw[0..8], b"BOMStore");

            let reader = BomReader::parse(&raw).unwrap();
            let actual = reader.read_tree("T").unwrap();
            prop_assert_eq!(actual.len(), expected.len());
            for ((ak, av), (ek, ev)) in actual.iter().zip(expected.iter()) {
                prop_assert_eq!(ak.as_ref(), ek.as_slice());
                prop_assert_eq!(*av, ev.as_slice());
            }
        }

        #[test]
        fn proptest_bom_inline_u32_tree_roundtrip(
            pairs in prop::collection::vec(
                (any::<u32>(), prop::collection::vec(any::<u8>(), 1..=24)),
                0..=64,
            ),
            node_size in 64u32..=256u32,
        ) {
            let mut expected = BTreeMap::new();
            let mut sorted_input = pairs.clone();
            sorted_input.sort_by_key(|a| a.0);
            for (k, v) in &sorted_input {
                expected.insert(*k, v.clone());
            }

            let mut builder = BomBuilder::new();
            let tid = builder.add_inline_u32_tree(pairs, node_size);
            builder.add_var("U", tid);
            let raw = builder.finish().unwrap();

            let reader = BomReader::parse(&raw).unwrap();
            let actual = reader.read_tree("U").unwrap();
            prop_assert_eq!(actual.len(), expected.len());
            for ((ak, av), (ek, ev)) in actual.iter().zip(expected.iter()) {
                let key_u32 = u32::from_be_bytes(ak.as_ref().try_into().unwrap());
                prop_assert_eq!(key_u32, *ek);
                prop_assert_eq!(*av, ev.as_slice());
            }
        }

        #[test]
        fn proptest_corrupt_bom_bytes_never_panic(
            body in prop::collection::vec(any::<u8>(), 0..=1024),
            with_magic in any::<bool>(),
        ) {
            let mut buf = Vec::with_capacity(8 + body.len());
            if with_magic {
                buf.extend_from_slice(b"BOMStore");
            }
            buf.extend_from_slice(&body);
            if let Ok(r) = BomReader::parse(&buf) {
                for name in r.var_names() {
                    let _ = r.read_tree(name);
                }
            }
        }
    }
}
