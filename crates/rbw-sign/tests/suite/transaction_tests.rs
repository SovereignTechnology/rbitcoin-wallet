//! `core:src/test/transaction_tests.cpp`: `test_big_witness_transaction` and `test_witness`. The other cases are in
//! `rbw-keys` and `rbw-script`, or are about standardness.

use rbw_descriptor::{DummySigningProvider, FillableSigningProvider};
use rbw_keys::destination::{Destination, script_for_destination};
use rbw_keys::sighash::{
    PrecomputedTransactionData, SIGHASH_ALL, SIGHASH_ANYONECANPAY, SIGHASH_NONE, SIGHASH_SINGLE,
};
use rbw_keys::signature_data::SignatureData;
use rbw_keys::solver::{script_for_multisig, script_for_raw_pub_key};
use rbw_keys::{Key, OutPoint, PubKey, Script, Transaction, TxIn, TxOut, Txid};
use rbw_script::{
    BaseSignatureChecker, ExecutionData, SigVersion, TransactionSignatureChecker, VerifyFlags,
    eval_script, verify_script,
};
use rbw_sign::{
    SignOptions, TransactionSignatureCreator, data_from_transaction, produce_signature,
    sign_signature, update_input,
};

use crate::common::{keys, keystore, sign_output};
use crate::rng::Rng;
use crate::support::{p2sh, p2wpkh, p2wsh, random_key, verify_input};

/// Core's transaction has 4500 inputs; a legacy hash would take long, and a witness one does not. This one has 500.
#[test]
fn big_witness_transaction() {
    const INPUTS: u32 = 500;
    let [key] = keys::<1>(0x6269_6721);
    let store = keystore(std::slice::from_ref(&key));
    let script_pub_key = p2wpkh(&key.pub_key());
    let mut transaction = Transaction {
        version: 1,
        ..Transaction::default()
    };
    let mut txid = Txid([0; 32]);
    txid.0[1] = 1;
    for index in 0..INPUTS {
        transaction.inputs.push(TxIn {
            prevout: OutPoint { txid, index },
            ..TxIn::default()
        });
        transaction.outputs.push(TxOut {
            value: 1000,
            script_pub_key: Script::new().int(1),
        });
    }
    let acp = SIGHASH_ANYONECANPAY;
    let mut hash_types = Vec::new();
    for base in [SIGHASH_NONE, SIGHASH_SINGLE, SIGHASH_ALL] {
        hash_types.extend([base | acp, base]);
    }
    for index in 0..transaction.inputs.len() {
        let hash_type = hash_types[index % hash_types.len()];
        let signed = sign_signature(
            &store,
            &script_pub_key,
            &mut transaction,
            index,
            1000,
            SignOptions::new(i32::from(hash_type)),
            &mut SignatureData::default(),
        );
        assert!(signed);
    }
    let data = PrecomputedTransactionData::new(&transaction, Vec::new(), false).unwrap();
    assert!(data.is_bip143_ready());
    for (index, input) in transaction.inputs.iter().enumerate() {
        let verified = verify_script(
            &input.script_sig,
            &script_pub_key,
            &input.witness,
            VerifyFlags::P2SH.union(VerifyFlags::WITNESS),
            &TransactionSignatureChecker::new(&transaction, index, 1000, Some(&data)),
        );
        assert_eq!(verified, Ok(()));
    }
}

/// `CreateCreditAndSpend` (`core:src/test/transaction_tests.cpp:420-458`).
fn credit_and_spend(
    store: &FillableSigningProvider,
    script: &Script,
    success: bool,
) -> (Transaction, Transaction) {
    let credit = Transaction {
        version: 1,
        inputs: vec![TxIn::default()],
        outputs: vec![TxOut {
            value: 1,
            script_pub_key: script.clone(),
        }],
        lock_time: 0,
    };
    let prevout = OutPoint {
        txid: credit.txid(),
        index: 0,
    };
    let mut spend = Transaction {
        version: 1,
        inputs: vec![TxIn {
            prevout,
            ..TxIn::default()
        }],
        outputs: vec![TxOut {
            value: 1,
            script_pub_key: Script::new(),
        }],
        lock_time: 0,
    };
    assert_eq!(
        sign_output(store, &credit, &mut spend, SIGHASH_ALL),
        success
    );
    (credit, spend)
}

/// `CheckWithFlag` (`core:src/test/transaction_tests.cpp:460-466`).
fn check(credit: &Transaction, spend: &Transaction, flags: VerifyFlags, success: bool) {
    let output = &credit.outputs[0];
    let verified = verify_input(spend, &output.script_pub_key, output.value, flags);
    assert_eq!(verified.is_ok(), success);
}

const P2SH: VerifyFlags = VerifyFlags::P2SH;
const WITNESS: VerifyFlags = VerifyFlags::P2SH.union(VerifyFlags::WITNESS);

/// The four checks, without flags, with `P2SH`, with `WITNESS` and with the standard ones.
fn check_all(credit: &Transaction, spend: &Transaction, success: [bool; 4]) {
    let flags = [VerifyFlags::NONE, P2SH, WITNESS, VerifyFlags::STANDARD];
    for (flags, success) in flags.into_iter().zip(success) {
        check(credit, spend, flags, success);
    }
}

/// `ReplaceRedeemScript` (`core:src/test/transaction_tests.cpp:484-491`), for a scriptSig without numbers.
fn replace_redeem_script(script_sig: &mut Script, redeem_script: &Script) {
    let mut stack = Vec::new();
    let evaluated = eval_script(
        &mut stack,
        script_sig,
        VerifyFlags::STRICTENC,
        &BaseSignatureChecker,
        SigVersion::Base,
        &mut ExecutionData::default(),
    );
    assert_eq!(evaluated, Ok(()));
    *stack.last_mut().unwrap() = redeem_script.as_bytes().to_vec();
    *script_sig = stack
        .iter()
        .fold(Script::new(), |script, element| script.data(element));
}

/// `CombineSignatures` (`core:src/test/transaction_tests.cpp:563-570`).
fn combine(one: &Transaction, other: &Transaction, credit: &Transaction) -> SignatureData {
    let output = &credit.outputs[0];
    let mut data = data_from_transaction(one, 0, output).unwrap();
    data.merge(data_from_transaction(other, 0, output).unwrap());
    let creator = TransactionSignatureCreator::new(one, 0, output.value, None, SignOptions::new(0));
    produce_signature(
        &DummySigningProvider,
        &creator,
        &output.script_pub_key,
        &mut data,
    );
    data
}

#[test]
fn witness() {
    let mut rng = Rng::new(0x7769_746e);
    let [key1, key2, key3]: [Key; 3] = std::array::from_fn(|_| random_key(&mut rng, true));
    let [key1l, key2l]: [Key; 2] = std::array::from_fn(|_| random_key(&mut rng, false));
    let mut store = keystore(&[key1.clone(), key2.clone(), key1l.clone(), key2l.clone()]);
    let script1 = script_for_raw_pub_key(&key1.pub_key());
    let script2 = script_for_raw_pub_key(&key2.pub_key());
    let script1l = script_for_raw_pub_key(&key1l.pub_key());
    let script2l = script_for_raw_pub_key(&key2l.pub_key());
    let pair: [PubKey; 2] = [key1.pub_key(), key3.pub_key()];
    let multi = script_for_multisig(2, &pair);
    let witness1 = p2wpkh(&key1.pub_key());
    let witness2 = p2wpkh(&key2.pub_key());
    let witness1l = p2wpkh(&key1l.pub_key());
    let witness2l = p2wpkh(&key2l.pub_key());
    let witness_multi = p2wsh(&multi);
    for script in [
        &script1,
        &script2,
        &script1l,
        &script2l,
        &multi,
        &witness1,
        &witness2,
        &witness1l,
        &witness2l,
        &witness_multi,
    ] {
        assert!(store.add_cscript(script));
    }
    let mut store2 = keystore(std::slice::from_ref(&key3));
    assert!(store2.add_cscript(&multi));
    assert!(store2.add_cscript(&witness_multi));

    let all = [true; 4];
    for (first, second, wrong) in [
        // "Normal pay-to-compressed-pubkey."
        (&script1, &script2, [false, false, false, false]),
        // "Witness pay-to-compressed-pubkey (v0)."
        (&witness1, &witness2, [true, true, false, false]),
        // "Normal pay-to-uncompressed-pubkey."
        (&script1l, &script2l, [false, false, false, false]),
    ] {
        let (credit, spend) = credit_and_spend(&store, first, true);
        let (_, other) = credit_and_spend(&store, second, true);
        check_all(&credit, &spend, all);
        check_all(&credit, &other, wrong);
    }
    for (first, second, wrong) in [
        // "P2SH pay-to-compressed-pubkey."
        (&script1, &script2, [true, false, false, false]),
        // "P2SH witness pay-to-compressed-pubkey (v0)."
        (&witness1, &witness2, [true, true, false, false]),
        // "P2SH pay-to-uncompressed-pubkey."
        (&script1l, &script2l, [true, false, false, false]),
    ] {
        let (credit, spend) = credit_and_spend(&store, &p2sh(first), true);
        let (_, mut other) = credit_and_spend(&store, &p2sh(second), true);
        replace_redeem_script(&mut other.inputs[0].script_sig, first);
        check_all(&credit, &spend, all);
        check_all(&credit, &other, wrong);
    }

    // "Signing disabled for witness pay-to-uncompressed-pubkey (v1)", and for P2SH of it.
    for script in [&witness1l, &witness2l] {
        credit_and_spend(&store, script, false);
        credit_and_spend(&store, &p2sh(script), false);
    }

    // The 2-of-2 multisigs: what each half of the signatures does, and what both do.
    for (script, half, whole) in [
        // "Normal 2-of-2 multisig"
        (
            &multi,
            (VerifyFlags::NONE, VerifyFlags::NONE),
            VerifyFlags::NONE,
        ),
        // "P2SH 2-of-2 multisig"
        (&p2sh(&multi), (VerifyFlags::NONE, P2SH), P2SH),
        // "Witness 2-of-2 multisig"
        (&witness_multi, (VerifyFlags::NONE, WITNESS), WITNESS),
        // "P2SH witness 2-of-2 multisig"
        (&p2sh(&witness_multi), (P2SH, WITNESS), WITNESS),
    ] {
        let (credit, mut spend) = credit_and_spend(&store, script, false);
        let (credit2, spend2) = credit_and_spend(&store2, script, false);
        let (passes, fails) = half;
        for spend in [&spend, &spend2] {
            check(&credit, spend, fails, false);
            if passes != fails {
                check(&credit, spend, passes, true);
            }
        }
        assert!(credit == credit2);
        let data = combine(&spend, &spend2, &credit);
        update_input(&mut spend.inputs[0], &data);
        check(&credit, &spend, whole, true);
        check(&credit, &spend, VerifyFlags::STANDARD, true);
    }
    // Ours: the destinations are what Core makes them of.
    let witness1_destination = Destination::WitnessV0KeyHash(key1.pub_key().id().0);
    assert!(witness1 == script_for_destination(&witness1_destination));
}
