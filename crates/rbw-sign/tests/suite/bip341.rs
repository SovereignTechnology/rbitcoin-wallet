//! `bip341_wallet_vectors.json`: the key path spends, with the signature creator as `bip341_keypath_test_vectors`
//! (`core:src/test/script_tests.cpp:1630-1704`) makes them, and with whole transactions.

use std::collections::BTreeMap;

use rbw_coreutil::hex_str;
use rbw_descriptor::FlatSigningProvider;
use rbw_keys::serialize::Reader;
use rbw_keys::sighash::{PrecomputedTransactionData, SIGHASH_DEFAULT};
use rbw_keys::taproot_builder::TaprootBuilder;
use rbw_keys::{Key, KeyOriginInfo, Script, Transaction, TxOut, XOnlyPubKey};
use rbw_sign::{
    Coins, InputError, SignOptions, SignatureCreator, TaprootSpend, TransactionSignatureCreator,
    sign_transaction,
};

use crate::common::verify;
use crate::vectors::{array, elements, hex, load, text};

struct Spend {
    index: usize,
    key: Key,
    root: Option<[u8; 32]>,
    hash_type: u8,
    witness: String,
}

fn read() -> (Transaction, Vec<TxOut>, Vec<Spend>, Transaction) {
    let tests = load("bip341_wallet_vectors.json");
    let [vector] = elements(tests.find_value("keyPathSpending")) else {
        panic!("one vector");
    };
    let transaction = |text: &str| {
        let bytes = hex(text);
        Transaction::unserialize(&mut Reader::new(&bytes), true).unwrap()
    };
    let given = vector.find_value("given");
    let unsigned = transaction(text(given.find_value("rawUnsignedTx")));
    let full = vector.find_value("auxiliary").find_value("fullySignedTx");
    let spent = elements(given.find_value("utxosSpent"))
        .iter()
        .map(|output| TxOut {
            value: output.find_value("amountSats").get_int::<i64>().unwrap(),
            script_pub_key: Script::from(hex(text(output.find_value("scriptPubKey")))),
        })
        .collect();
    let spends = elements(vector.find_value("inputSpending"))
        .iter()
        .map(|input| {
            let given = input.find_value("given");
            let number = |name| given.find_value(name).get_int::<i64>().unwrap();
            let root = given.find_value("merkleRoot");
            let witness = input.find_value("expected").find_value("witness");
            assert_eq!(elements(witness).len(), 1);
            Spend {
                index: usize::try_from(number("txinIndex")).unwrap(),
                key: Key::from_slice(&hex(text(given.find_value("internalPrivkey"))), true)
                    .unwrap(),
                root: (!root.is_null()).then(|| array(text(root))),
                hash_type: u8::try_from(number("hashType")).unwrap(),
                witness: text(witness.at(0)).to_owned(),
            }
        })
        .collect();
    (unsigned, spent, spends, transaction(text(full)))
}

#[test]
fn bip341_keypath_test_vectors() {
    let (transaction, spent, spends, _) = read();
    let data = PrecomputedTransactionData::new(&transaction, spent.clone(), true).unwrap();
    assert!(data.is_bip341_ready());
    assert_eq!(spends.len(), 7);
    for spend in spends {
        let mut provider = FlatSigningProvider::new();
        let pub_key = spend.key.pub_key();
        provider.keys.insert(pub_key.id(), spend.key);
        let creator = TransactionSignatureCreator::new(
            &transaction,
            spend.index,
            spent[spend.index].value,
            Some(&data),
            SignOptions::new(i32::from(spend.hash_type)),
        );
        let root = spend.root.unwrap_or_default();
        let signature = creator
            .create_schnorr_sig(
                &provider,
                &XOnlyPubKey::from_pub_key(&pub_key).unwrap(),
                TaprootSpend::KeyPath {
                    merkle_root: Some(&root),
                },
            )
            .unwrap();
        assert_eq!(hex_str(&signature), spend.witness);

        // Without all outputs that are spent, and without the key, there is none.
        let alone = TransactionSignatureCreator::new(
            &transaction,
            spend.index,
            spent[spend.index].value,
            None,
            SignOptions::new(i32::from(spend.hash_type)),
        );
        let key = XOnlyPubKey::from_pub_key(&pub_key).unwrap();
        let path = TaprootSpend::KeyPath {
            merkle_root: Some(&root),
        };
        assert!(alone.create_schnorr_sig(&provider, &key, path).is_none());
        let nobody = FlatSigningProvider::new();
        assert!(creator.create_schnorr_sig(&nobody, &key, path).is_none());
    }
}

/// Each input is signed by a provider that knows its tree, or the root of it and no leaf.
#[test]
fn whole_inputs() {
    let (unsigned, spent, spends, full) = read();
    let coins: Coins = unsigned
        .inputs
        .iter()
        .zip(&spent)
        .map(|(input, output)| (input.prevout, output.clone()))
        .collect();
    let mut transaction = unsigned;
    for spend in &spends {
        let pub_key = spend.key.pub_key();
        let internal = XOnlyPubKey::from_pub_key(&pub_key).unwrap();
        let mut builder = TaprootBuilder::new();
        if let Some(root) = &spend.root {
            builder.add_omitted(0, root);
        }
        let output = builder.finalize(&internal).unwrap();
        let script = Script::new().int(1).data(&output.0);
        assert!(script == spent[spend.index].script_pub_key);
        let mut provider = FlatSigningProvider::new();
        provider.keys.insert(pub_key.id(), spend.key.clone());
        provider
            .origins
            .insert(pub_key.id(), (pub_key, KeyOriginInfo::default()));
        provider.tr_trees.insert(output, builder);

        let mut errors = BTreeMap::new();
        let options = SignOptions::new(i32::from(spend.hash_type));
        assert!(!sign_transaction(
            &mut transaction,
            &provider,
            &coins,
            options,
            &mut errors
        ));
        // Every input is looked at, and its error is whether it is signed by now.
        assert!(!errors.contains_key(&spend.index));
        let witness = &transaction.inputs[spend.index].witness;
        assert_eq!(witness.len(), 1);
        assert_eq!(hex_str(&witness[0]), spend.witness);
    }
    let verified = verify(&transaction, &coins);
    for (index, (ours, theirs)) in transaction.inputs.iter().zip(&full.inputs).enumerate() {
        let key_path = spends.iter().any(|spend| spend.index == index);
        assert_eq!(verified[index].is_ok(), key_path, "{index}");
        if key_path {
            assert!(ours.witness == theirs.witness);
        }
    }

    // The two that are left are of no taproot.
    let mut errors: BTreeMap<usize, InputError> = BTreeMap::new();
    let options = SignOptions::new(i32::from(SIGHASH_DEFAULT));
    let nobody = FlatSigningProvider::new();
    assert!(!sign_transaction(
        &mut transaction,
        &nobody,
        &coins,
        options,
        &mut errors
    ));
    let left: Vec<usize> = errors.into_keys().collect();
    let others: Vec<usize> = (0..spent.len())
        .filter(|index| spends.iter().all(|spend| spend.index != *index))
        .collect();
    assert_eq!(left, others);
}
