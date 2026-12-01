//! The taproot trees: `script_standard_taproot_builder` and `bip341_spk_test_vectors` of
//! `core:src/test/script_standard_tests.cpp:387-493`, and `InferTaprootTree`, for which Core has no test of its own.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use rbw_coreutil::{hex_str, try_parse_hex};
use rbw_descriptor::{
    ControlBlock, LeafScript, TaprootBuilder, TaprootSpendData, infer_taproot_tree,
};
use rbw_json::Value;
use rbw_keys::hash::sha256;
use rbw_keys::key_io::encode_destination;
use rbw_keys::opcode::OP_CHECKSIG;
use rbw_keys::params::MAIN;
use rbw_keys::taproot::{LEAF_TAPSCRIPT, tapbranch_hash, tapleaf_hash};
use rbw_keys::{Destination, Script, XOnlyPubKey, script_for_destination};

use crate::material::x_only;
use crate::rng::Rng;

fn array(text: &str) -> [u8; 32] {
    try_parse_hex(text).unwrap().try_into().unwrap()
}

#[test]
fn valid_depths() {
    let valid = |depths: &[usize]| TaprootBuilder::valid_depths(depths.iter().copied());
    let good: [&[usize]; 5] = [&[], &[0], &[1, 1], &[1, 2, 2], &[2, 2, 1]];
    // Every list of at most three depths up to 2 (`core:src/test/script_standard_tests.cpp:389-428`).
    let mut lists: Vec<Vec<usize>> = vec![Vec::new()];
    for len in 0..3 {
        let longest: Vec<Vec<usize>> = lists.iter().filter(|l| l.len() == len).cloned().collect();
        for list in longest {
            for depth in 0..=2 {
                let mut list = list.clone();
                list.push(depth);
                lists.push(list);
            }
        }
    }
    assert_eq!(lists.len(), 1 + 3 + 9 + 27);
    for list in &lists {
        assert_eq!(valid(list), good.contains(&list.as_slice()), "{list:?}");
    }
    // `core:src/test/script_standard_tests.cpp:429-431`.
    let mut long: Vec<usize> = vec![2, 2, 2];
    long.extend(3..=12);
    long.extend([14, 14, 14]);
    long.extend(15..=28);
    long.extend([31; 7]);
    long.extend(32..=128);
    long.push(128);
    assert!(valid(&long));
    let down_from = |top: usize| -> Vec<usize> {
        let mut list = vec![top];
        list.extend((1..=top).rev());
        list
    };
    assert!(valid(&down_from(128)));
    assert!(!valid(&down_from(129)));
}

#[test]
fn builder() {
    let inner = XOnlyPubKey(array(
        "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    ));
    let key_1 = array("c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5");
    let key_2 = array("f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9");
    let script_1 = Script::new().data(&key_1).op(OP_CHECKSIG);
    let script_2 = Script::new().data(&key_2).op(OP_CHECKSIG);
    // A `uint256` is written from its last byte.
    let mut hash_3 = array("31fe7061656bea2a36aa60a2f7ef940578049273746935d296426dc0afd86b68");
    hash_3.reverse();

    let mut builder = TaprootBuilder::new();
    assert!(builder.is_valid() && builder.is_complete() && !builder.has_scripts());
    builder.add(2, script_2.as_bytes(), 0xc0, true);
    assert!(builder.is_valid() && !builder.is_complete() && builder.has_scripts());
    builder.add_omitted(2, &hash_3);
    assert!(builder.is_valid() && !builder.is_complete());
    // Ours: Core asserts in these.
    assert!(builder.clone().finalize(&inner).is_none());
    assert!(builder.tree_tuples().is_none() && builder.spend_data().is_none());
    builder.add(1, script_1.as_bytes(), 0xc0, true);
    assert!(builder.is_valid() && builder.is_complete());
    assert!(builder.spend_data().is_none());
    let output = builder.finalize(&inner).unwrap();
    assert!(builder.is_valid() && builder.is_complete());
    assert_eq!(
        encode_destination(&Destination::WitnessV1Taproot(output), &MAIN),
        "bc1pj6gaw944fy0xpmzzu45ugqde4rz7mqj5kj0tg8kmr5f0pjq8vnaqgynnge"
    );
    // The omitted one is in no answer.
    assert_eq!(
        builder.tree_tuples().unwrap(),
        [
            (1, 0xc0, LeafScript(script_1.as_bytes().to_vec())),
            (2, 0xc0, LeafScript(script_2.as_bytes().to_vec())),
        ]
    );
    // Nothing can follow a whole tree, and no leaf has an odd version. A leaf that is too deep is seen when its sibling
    // comes.
    assert!(!builder.clone().add(0, b"", 0xc0, true).is_valid());
    builder.add(1, b"", 0xc0, true);
    assert!(builder.is_valid() && !builder.is_complete());
    assert!(!builder.add(1, b"", 0xc0, true).is_valid());
    assert!(!TaprootBuilder::new().add(0, b"", 0xc1, true).is_valid());
    assert!(!TaprootBuilder::new().add(129, b"", 0xc0, true).is_valid());
    // Not a point.
    assert!(
        TaprootBuilder::new()
            .finalize(&XOnlyPubKey([0xff; 32]))
            .is_none()
    );
}

/// Core's vectors, which `rbw-keys` has a copy of.
fn bip341_vectors() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../rbw-keys/tests/data/core-32.1/test-data/bip341_wallet_vectors.json");
    let bytes = fs::read(path).expect("a vendored file");
    assert_eq!(
        hex_str(&sha256(&bytes)),
        "403e19fb81dd1f31e745699216308f61fb403774b2aafa87b631b8f7c042d37f"
    );
    Value::read(&bytes).expect("JSON")
}

/// Adds the leaves of a tree, and their numbers to the map.
fn add_tree(
    node: &Value,
    depth: usize,
    builder: &mut TaprootBuilder,
    numbers: &mut BTreeMap<(LeafScript, u8), usize>,
) {
    if node.is_null() {
        return;
    }
    if !node.is_object() {
        add_tree(node.at(0), depth + 1, builder, numbers);
        add_tree(node.at(1), depth + 1, builder, numbers);
        return;
    }
    let script = try_parse_hex(node.find_value("script").get_str().unwrap()).unwrap();
    let number = |name: &str| node.find_value(name).get_int::<i64>().unwrap();
    let version = u8::try_from(number("leafVersion")).unwrap();
    builder.add(depth, &script, version, true);
    numbers.insert(
        (LeafScript(script), version),
        usize::try_from(number("id")).unwrap(),
    );
}

#[test]
fn bip341_spk_test_vectors() {
    let tests = bip341_vectors();
    let vectors = tests.find_value("scriptPubKey").values();
    assert_eq!(vectors.len(), 7);
    for vector in vectors {
        let given = vector.find_value("given");
        let expected = vector.find_value("expected");
        let mut builder = TaprootBuilder::new();
        let mut numbers = BTreeMap::new();
        add_tree(
            given.find_value("scriptTree"),
            0,
            &mut builder,
            &mut numbers,
        );
        let internal = XOnlyPubKey(array(given.find_value("internalPubkey").get_str().unwrap()));
        let output = builder.finalize(&internal).unwrap();
        let destination = Destination::WitnessV1Taproot(output);
        assert_eq!(
            hex_str(script_for_destination(&destination).as_bytes()),
            expected.find_value("scriptPubKey").get_str().unwrap()
        );
        assert_eq!(
            encode_destination(&destination, &MAIN),
            expected.find_value("bip350Address").get_str().unwrap()
        );
        let data = builder.spend_data().unwrap();
        let root = vector.find_value("intermediary").find_value("merkleRoot");
        if root.is_null() {
            assert_eq!(data.merkle_root, [0; 32]);
        } else {
            assert_eq!(hex_str(&data.merkle_root), root.get_str().unwrap());
        }
        assert_eq!(data.scripts.len(), numbers.len());
        for (leaf, number) in &numbers {
            let block = expected.find_value("scriptPathControlBlocks").at(*number);
            let block = try_parse_hex(block.get_str().unwrap()).unwrap();
            assert!(data.scripts[leaf] == BTreeSet::from([ControlBlock(block)]));
        }
        // Ours: the tree can be had back from what is needed to spend it.
        assert_same_tree(&data, &output, &builder);
    }
}

/// What is inferred from the data builds the same output, and is what went in, but for which child is which: the hash of a
/// branch does not say that.
fn assert_same_tree(data: &TaprootSpendData, output: &XOnlyPubKey, builder: &TaprootBuilder) {
    let leaves = infer_taproot_tree(data, output).expect("a tree");
    let mut again = TaprootBuilder::new();
    for leaf in &leaves {
        again.add(leaf.depth, leaf.script, leaf.leaf_version, true);
    }
    assert_eq!(again.finalize(&data.internal_key), Some(*output));
    let sorted = |builder: &TaprootBuilder| {
        let mut tuples = builder.tree_tuples().unwrap();
        tuples.sort();
        tuples
    };
    assert_eq!(sorted(&again), sorted(builder));
    assert!(again.spend_data().unwrap() == *data);
}

/// Adds a random tree: at most `limit` leaves, and few enough scripts that some are there twice.
fn random_tree(rng: &mut Rng, depth: usize, builder: &mut TaprootBuilder) {
    if depth < 6 && rng.below(6) > depth {
        random_tree(rng, depth + 1, builder);
        random_tree(rng, depth + 1, builder);
    } else {
        let script = [u8::try_from(rng.below(4)).unwrap()];
        let version = *rng.pick(&[0xc0, 0xc0, 0xc0, 0xc2]);
        builder.add(depth, &script, version, true);
    }
}

#[test]
fn random_trees_are_inferred() {
    let mut rng = Rng::new(0x7a9);
    for n in 0..60 {
        let mut builder = TaprootBuilder::new();
        random_tree(&mut rng, 0, &mut builder);
        let output = builder.finalize(&x_only(n)).unwrap();
        assert_same_tree(&builder.spend_data().unwrap(), &output, &builder);
    }
}

#[test]
fn incomplete_or_foreign_data_is_not_inferred() {
    let mut builder = TaprootBuilder::new();
    for (depth, script) in [(2, b"a"), (2, b"b"), (1, b"c")] {
        builder.add(depth, script, LEAF_TAPSCRIPT, true);
    }
    let output = builder.finalize(&x_only(1)).unwrap();
    let data = builder.spend_data().unwrap();
    assert_eq!(infer_taproot_tree(&data, &output).unwrap().len(), 3);

    // Another output, internal key or root.
    assert!(infer_taproot_tree(&data, &x_only(1)).is_none());
    for change in [
        |data: &mut TaprootSpendData| data.internal_key = x_only(2),
        |data: &mut TaprootSpendData| data.merkle_root[0] ^= 1,
        |data: &mut TaprootSpendData| data.merkle_root = [0; 32],
    ] {
        let mut data = data.clone();
        change(&mut data);
        assert!(infer_taproot_tree(&data, &output).is_none());
    }
    // A leaf is missing.
    for leaf in data.scripts.keys() {
        let mut data = data.clone();
        data.scripts.remove(leaf);
        assert!(infer_taproot_tree(&data, &output).is_none());
    }
    // Records that make no sense are skipped, as in `core:src/script/signingprovider.cpp:534-544`.
    let mut more = data.clone();
    let block = data.scripts.values().next().unwrap().first().unwrap();
    let key = data.scripts.keys().next().unwrap().clone();
    for (script, version, control) in [
        (LeafScript(b"x".to_vec()), LEAF_TAPSCRIPT, block.0.clone()),
        (key.0.clone(), 0xc2, block.0.clone()),
        (key.0.clone(), 0xc1, block.0.clone()),
        (key.0.clone(), LEAF_TAPSCRIPT, Vec::new()),
        (key.0.clone(), LEAF_TAPSCRIPT, block.0[..40].to_vec()),
        (key.0.clone(), LEAF_TAPSCRIPT, block.0[..33].to_vec()),
        (key.0, LEAF_TAPSCRIPT, vec![0xc0; 33 + 32 * 129]),
    ] {
        more.scripts
            .entry((script, version))
            .or_default()
            .insert(ControlBlock(control));
    }
    assert_eq!(infer_taproot_tree(&more, &output).unwrap().len(), 3);
    // No tree.
    let mut builder = TaprootBuilder::new();
    let output = builder.finalize(&x_only(1)).unwrap();
    let data = builder.spend_data().unwrap();
    assert!(infer_taproot_tree(&data, &output).unwrap().is_empty());
}

/// Spend data of leaves with their Merkle branches.
fn spend_data(
    leaves: Vec<(Vec<u8>, Vec<[u8; 32]>)>,
    merkle_root: [u8; 32],
) -> (TaprootSpendData, XOnlyPubKey) {
    let internal_key = x_only(3);
    let (output, parity) = internal_key.create_tap_tweak(Some(&merkle_root)).unwrap();
    let mut data = TaprootSpendData {
        internal_key,
        merkle_root,
        scripts: BTreeMap::new(),
    };
    for (script, branch) in leaves {
        let mut control = vec![LEAF_TAPSCRIPT | u8::from(parity)];
        control.extend_from_slice(&internal_key.0);
        control.extend(branch.iter().flatten());
        data.scripts.insert(
            (LeafScript(script), LEAF_TAPSCRIPT),
            BTreeSet::from([ControlBlock(control)]),
        );
    }
    (data, output)
}

/// A full tree of one script: one control block for two to the power of `depth` leaves.
fn one_script(depth: usize) -> (TaprootSpendData, XOnlyPubKey) {
    let mut hash = tapleaf_hash(LEAF_TAPSCRIPT, b"same");
    let mut branch = Vec::new();
    for _ in 0..depth {
        branch.push(hash);
        hash = tapbranch_hash(&hash, &hash);
    }
    spend_data(vec![(b"same".to_vec(), branch)], hash)
}

/// A tree of two equal subtrees, each of one more leaf and a tree of two equal subtrees, and so on: one control block for each
/// level, and 3 * 2^levels - 2 leaves.
fn doubled(levels: u8) -> (TaprootSpendData, XOnlyPubKey) {
    let mut hash = tapleaf_hash(LEAF_TAPSCRIPT, b"same");
    let mut leaves = vec![(b"same".to_vec(), Vec::new())];
    for level in 0..levels {
        let script = vec![level];
        let leaf = tapleaf_hash(LEAF_TAPSCRIPT, &script);
        for (_, branch) in &mut leaves {
            branch.push(leaf);
        }
        leaves.push((script, vec![hash]));
        let subtree = tapbranch_hash(&hash, &leaf);
        for (_, branch) in &mut leaves {
            branch.push(subtree);
        }
        hash = tapbranch_hash(&subtree, &subtree);
    }
    spend_data(leaves, hash)
}

#[test]
fn equal_subtrees_are_counted_and_bounded() {
    for levels in [0, 1, 2, 3, 7, 13] {
        let (data, output) = doubled(levels);
        let leaves = infer_taproot_tree(&data, &output).unwrap();
        assert_eq!(leaves.len(), 3 * (1 << levels) - 2);
        // The leaves fill the tree.
        let depth = 2 * usize::from(levels);
        let parts = leaves
            .iter()
            .map(|leaf| 1_u64 << (depth - leaf.depth))
            .sum::<u64>();
        assert_eq!(parts, 1 << depth);
    }
    // Core would make up to 2^65 leaves.
    for levels in [14, 32, 64] {
        let (data, output) = doubled(levels);
        assert!(infer_taproot_tree(&data, &output).is_none());
    }
}

/// As in Core, a tree is not inferred when one of two equal subtrees consists of two equal subtrees itself: the hash of the one
/// that is explored is not known, and so it is not seen that its own two are equal (`core:src/script/signingprovider.cpp:557-570`,
/// `core:src/script/signingprovider.cpp:601-602`).
#[test]
fn equal_subtrees_of_equal_subtrees() {
    for (depth, leaves) in [
        (0, Some(1)),
        (1, Some(2)),
        (2, None),
        (5, None),
        (128, None),
    ] {
        let (data, output) = one_script(depth);
        let inferred = infer_taproot_tree(&data, &output);
        assert_eq!(inferred.map(|list| list.len()), leaves);
    }
}

#[test]
fn spend_data_merge() {
    let (one, _) = one_script(1);
    let (two, _) = one_script(2);
    let mut all = TaprootSpendData::default();
    all.merge(one.clone());
    assert!(all == one);
    // The internal key and the root that are there stay (`core:src/script/signingprovider.cpp:375-388`).
    all.merge(two.clone());
    assert!(all.internal_key == one.internal_key && all.merkle_root == one.merkle_root);
    assert_eq!(all.scripts.values().next().unwrap().len(), 2);
    let blocks: Vec<usize> = all.scripts.values().flatten().map(|b| b.0.len()).collect();
    assert_eq!(blocks, [65, 97]);
}
