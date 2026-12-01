//! `bip341_wallet_vectors.json`, and `compute_tapbranch` and `compute_tapleaf` of `core:src/test/script_tests.cpp:1706-1722`.
//!
//! Core builds the trees with `TaprootBuilder`, which is in `rbw-descriptor` and is tested there; here each root and each
//! control block is computed from the leaves. Its check of the five single hashes is made through the signature hashes they are part of.

use rbw_coreutil::hex_str;
use rbw_json::Value;
use rbw_keys::hash::HashWriter;
use rbw_keys::key_io::encode_destination;
use rbw_keys::params::MAIN;
use rbw_keys::serialize::{Reader, Sink};
use rbw_keys::sighash::{PrecomputedTransactionData, schnorr_signature_hash};
use rbw_keys::taproot::{merkle_root, tapbranch_hash, tapleaf_hash, verify_commitment};
use rbw_keys::{Destination, Key, Script, Transaction, TxOut, XOnlyPubKey, script_for_destination};

use crate::vectors::{array, elements, hex, load, text};

/// A `uint256` literal: its bytes are in the order opposite to the text's (`core:src/uint256.h:124-132`).
fn uint256(text: &str) -> [u8; 32] {
    let mut bytes: [u8; 32] = array(text);
    bytes.reverse();
    bytes
}

#[test]
fn compute_tapbranch() {
    assert_eq!(
        tapbranch_hash(
            &uint256("8ad69ec7cf41c2a4001fd1f738bf1e505ce2277acdcaa63fe4765192497f47a7"),
            &uint256("f224a923cd0021ab202ab139cc56802ddb92dcfc172b9212261a539df79a112a"),
        ),
        uint256("a64c5b7b943315f9b805d7a7296bedfcfd08919270a1f7a1466e98f8693d8cd9")
    );
}

#[test]
fn compute_tapleaf() {
    assert_eq!(
        tapleaf_hash(0xc0, b"foobar"),
        uint256("edbc10c272a1215dcdcc11d605b9027b5ad6ed97cd45521203f136767b5b9c06")
    );
    assert_eq!(
        tapleaf_hash(0xc2, b"foobar"),
        uint256("8b5c4f90ae6bf76e259dbef5d8a59df06359c391b59263741b25eca76451b27a")
    );
}

/// A leaf of a tree: its number, its version, its hash and the path to the root.
struct Leaf {
    id: usize,
    version: u8,
    hash: [u8; 32],
    path: Vec<[u8; 32]>,
}

/// The root of a tree and its leaves.
fn tree(node: &Value) -> ([u8; 32], Vec<Leaf>) {
    if node.is_object() {
        let version =
            u8::try_from(node.find_value("leafVersion").get_int::<i64>().unwrap()).unwrap();
        let hash = tapleaf_hash(version, &hex(text(node.find_value("script"))));
        let leaf = Leaf {
            id: usize::try_from(node.find_value("id").get_int::<i64>().unwrap()).unwrap(),
            version,
            hash,
            path: Vec::new(),
        };
        return (hash, vec![leaf]);
    }
    let (left, mut leaves) = tree(node.at(0));
    let (right, others) = tree(node.at(1));
    for leaf in &mut leaves {
        leaf.path.push(right);
    }
    for mut leaf in others {
        leaf.path.push(left);
        leaves.push(leaf);
    }
    (tapbranch_hash(&left, &right), leaves)
}

#[test]
fn bip341_spk_test_vectors() {
    let tests = load("bip341_wallet_vectors.json");
    let vectors = elements(tests.find_value("scriptPubKey"));
    assert_eq!(vectors.len(), 7);
    for (i, vector) in vectors.iter().enumerate() {
        let given = vector.find_value("given");
        let intermediary = vector.find_value("intermediary");
        let expected = vector.find_value("expected");
        let internal = XOnlyPubKey(array(text(given.find_value("internalPubkey"))));
        let (root, leaves) = if given.find_value("scriptTree").is_null() {
            assert!(intermediary.find_value("merkleRoot").is_null());
            (None, Vec::new())
        } else {
            let (root, leaves) = tree(given.find_value("scriptTree"));
            assert_eq!(
                hex_str(&root),
                text(intermediary.find_value("merkleRoot")),
                "{i}"
            );
            (Some(root), leaves)
        };
        assert_eq!(
            hex_str(&internal.tap_tweak_hash(root.as_ref())),
            text(intermediary.find_value("tweak")),
            "{i}"
        );
        let (output, parity) = internal.create_tap_tweak(root.as_ref()).unwrap();
        assert_eq!(
            hex_str(&output.0),
            text(intermediary.find_value("tweakedPubkey")),
            "{i}"
        );
        let destination = Destination::WitnessV1Taproot(output);
        assert_eq!(
            hex_str(script_for_destination(&destination).as_bytes()),
            text(expected.find_value("scriptPubKey")),
            "{i}"
        );
        assert_eq!(
            encode_destination(&destination, &MAIN),
            text(expected.find_value("bip350Address")),
            "{i}"
        );
        for leaf in &leaves {
            assert_eq!(
                hex_str(&leaf.hash),
                text(intermediary.find_value("leafHashes").at(leaf.id)),
                "{i}"
            );
            let mut control = vec![leaf.version | u8::from(parity)];
            control.extend_from_slice(&internal.0);
            control.extend(leaf.path.iter().flatten());
            assert_eq!(
                hex_str(&control),
                text(expected.find_value("scriptPathControlBlocks").at(leaf.id)),
                "{i}"
            );
            assert_eq!(merkle_root(&control, &leaf.hash), root);
            assert!(verify_commitment(&control, &output, &leaf.hash));
            assert!(!verify_commitment(&control, &internal, &leaf.hash));
            assert!(!verify_commitment(&control, &output, &[0; 32]));
            control[0] ^= 1;
            assert!(!verify_commitment(&control, &output, &leaf.hash));
            control.pop();
            assert!(!verify_commitment(&control, &output, &leaf.hash));
        }
    }
}

#[test]
fn bip341_keypath_test_vectors() {
    let tests = load("bip341_wallet_vectors.json");
    let vectors = elements(tests.find_value("keyPathSpending"));
    assert_eq!(vectors.len(), 1);
    for vector in vectors {
        let given = vector.find_value("given");
        let bytes = hex(text(given.find_value("rawUnsignedTx")));
        let mut transaction = Transaction::unserialize(&mut Reader::new(&bytes), true).unwrap();
        let spent: Vec<TxOut> = elements(given.find_value("utxosSpent"))
            .iter()
            .map(|output| TxOut {
                value: output.find_value("amountSats").get_int::<i64>().unwrap(),
                script_pub_key: Script::from(hex(text(output.find_value("scriptPubKey")))),
            })
            .collect();
        let cache = PrecomputedTransactionData::new(&transaction, spent.clone(), true).unwrap();
        assert!(cache.is_bip341_ready());
        let inputs = elements(vector.find_value("inputSpending"));
        assert_eq!(inputs.len(), 7);
        for input in inputs {
            let given = input.find_value("given");
            let intermediary = input.find_value("intermediary");
            let index =
                usize::try_from(given.find_value("txinIndex").get_int::<i64>().unwrap()).unwrap();
            let hash_type =
                u8::try_from(given.find_value("hashType").get_int::<i64>().unwrap()).unwrap();
            let key =
                Key::from_slice(&hex(text(given.find_value("internalPrivkey"))), true).unwrap();
            let root = given.find_value("merkleRoot");
            let root: Option<[u8; 32]> = (!root.is_null()).then(|| array(text(root)));
            let public = XOnlyPubKey::from_pub_key(&key.pub_key()).unwrap();
            assert_eq!(
                hex_str(&public.0),
                text(intermediary.find_value("internalPubkey"))
            );
            assert_eq!(
                hex_str(&public.tap_tweak_hash(root.as_ref())),
                text(intermediary.find_value("tweak"))
            );
            let hash =
                schnorr_signature_hash(&transaction, index, hash_type, &cache, None, None).unwrap();
            assert_eq!(hex_str(&hash), text(intermediary.find_value("sigHash")));
            let mut hasher = HashWriter::tagged("TapSighash");
            hasher.put(&hex(text(intermediary.find_value("sigMsg"))));
            assert_eq!(hasher.get_sha256(), hash);

            let mut signature = key
                .sign_schnorr(&hash, Some(&root.unwrap_or_default()), &[0; 32])
                .unwrap()
                .to_vec();
            if hash_type != 0 {
                signature.push(hash_type);
            }
            let expected = text(input.find_value("expected").find_value("witness").at(0));
            assert_eq!(hex_str(&signature), expected);
            transaction.inputs[index].witness = vec![signature];
        }
        // Ours: the whole signed transaction, less the inputs that are not key path spends.
        let full = hex(text(
            vector.find_value("auxiliary").find_value("fullySignedTx"),
        ));
        let full = Transaction::unserialize(&mut Reader::new(&full), true).unwrap();
        for (ours, theirs) in transaction.inputs.iter().zip(&full.inputs) {
            assert!(ours.witness.is_empty() || ours.witness == theirs.witness);
        }

        // Ours: where Core answers false (`core:src/script/interpreter.cpp:1514`, `:1526`, `:1560`).
        let hash = |index, hash_type, cache: &PrecomputedTransactionData| {
            schnorr_signature_hash(&transaction, index, hash_type, cache, None, None)
        };
        for hash_type in 0..=255u8 {
            let valid = matches!(hash_type, 0..=3 | 0x81..=0x83);
            assert_eq!(hash(0, hash_type, &cache).is_some(), valid, "{hash_type}");
        }
        let last = transaction.inputs.len() - 1;
        assert!(last >= transaction.outputs.len());
        assert!(hash(last, 3, &cache).is_none());
        assert!(hash(last, 0x83, &cache).is_none());
        assert!(hash(last, 1, &cache).is_some());
        assert!(hash(last + 1, 1, &cache).is_none());
        let without = PrecomputedTransactionData::new(&transaction, Vec::new(), true).unwrap();
        assert!(!without.is_bip341_ready() && without.is_bip143_ready());
        assert!(hash(0, 0, &without).is_none());
        let mut fewer = spent.clone();
        fewer.pop();
        assert!(PrecomputedTransactionData::new(&transaction, fewer, true).is_none());
    }
}
