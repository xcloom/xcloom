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
