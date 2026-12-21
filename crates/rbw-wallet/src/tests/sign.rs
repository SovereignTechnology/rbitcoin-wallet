//! Signing: `core:test/functional/wallet_signrawtransactionwithwallet.py`, `core:src/wallet/test/psbt_wallet_tests.cpp`, and the part of
//! `core:test/functional/rpc_psbt.py` that is `walletprocesspsbt` and needs nothing that spends.

use rbw_coreutil::{hex_str, try_parse_hex};
use rbw_json::Value;
use rbw_keys::serialize::Reader;
use rbw_keys::sighash::PrecomputedTransactionData;
use rbw_keys::transaction::{decode_hex_tx, encode_hex_tx};
use rbw_keys::{Destination, OutPoint, Script, Transaction, TxOut, Txid, key_io, params};
use rbw_psbt::{
    PartiallySignedTransaction, PsbtError, PsbtVersion, decode_base64_psbt, decode_raw_psbt,
};
use rbw_script::{TransactionSignatureChecker, VerifyFlags, verify_script};
use rbw_spkm::PsbtFillOptions;
use rbw_walletdb::flags::WalletFlags;

use super::{
    COIN, Fixture, at, done, import, js, len, mock_wallet, new_address, refused, script_of,
    set_flag, st, string,
};
use crate::played::{PlayedChain, PlayedHost, foreign, out, tx};
use crate::process::Process;
use crate::transaction::TxState;

/// A coinbase of the wallet's.
fn coinbase(fixture: &Fixture, process: &Process, kind: &str) -> Transaction {
    let address = string(process, "getnewaddress", &format!(r#"["",{kind:?}]"#));
    let coinbase = fixture.chain.mine(&script_of(process, &address), &[]);
    fixture.chain.deliver();
    coinbase
}

/// Spends it: ten coins to somebody else, the rest but a tenth to a change address.
fn spend(process: &Process, coinbase: &Transaction) -> Transaction {
    let change = script_of(process, &string(process, "getrawchangeaddress", "[]"));
    tx(
        &[out(coinbase, 0)],
        &[(10 * COIN, foreign(3)), (40 * COIN - COIN / 10, change)],
    )
}

fn sign(process: &Process, transaction: &Transaction) -> Value {
    let hex = encode_hex_tx(transaction);
    done(
        process,
        "signrawtransactionwithwallet",
        &format!("[{hex:?}]"),
    )
}

/// What every kind of address is signed for, and signing it again changes nothing
/// (`core:test/functional/wallet_signrawtransactionwithwallet.py:150-160`).
#[test]
fn a_transaction_that_is_signed() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    for kind in ["legacy", "p2sh-segwit", "bech32", "bech32m"] {
        let unsigned = spend(&process, &coinbase(&fixture, &process, kind));
        let signed = sign(&process, &unsigned);
        assert_eq!(js(&signed, "complete"), "true", "{kind}");
        assert_eq!(len_of(&signed), 2);
        let hex = st(&signed, "hex");
        let again = done(
            &process,
            "signrawtransactionwithwallet",
            &format!("[{hex:?}]"),
        );
        assert_eq!(js(&again, "complete"), "true");
        assert_eq!(st(&again, "hex"), hex);
        // What is signed is in the mempool's eyes too, whose outputs are found as the chain's.
        let signed = decode_hex_tx(&hex, false, true).unwrap();
        fixture.chain.add_to_mempool(&signed);
        fixture.chain.deliver();
        let change = script_of(&process, &string(&process, "getrawchangeaddress", "[]"));
        let child = tx(&[out(&signed, 1)], &[(39 * COIN, change)]);
        assert_eq!(js(&sign(&process, &child), "complete"), "true");
    }
}

fn len_of(object: &Value) -> usize {
    object.get_keys().unwrap().len()
}

/// `core:test/functional/wallet_signrawtransactionwithwallet.py:44-56`, `:117-148`.
#[test]
fn errors_of_signing() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let method = "signrawtransactionwithwallet";
    assert_eq!(
        refused(&process, method, r#"["00"]"#),
        "-22: TX decode failed. Make sure the tx has at least one input."
    );
    let raw = "020000000156b958f78e3f24e0b2f4e4db1255426b0902027cb37e3ddadb52e37c3557dddb0000000000ffffffff01c0a6b929010000001600149a2ee8c77140a053f36018ac8124a6ececc1668a00000000";
    assert_eq!(
        refused(&process, method, &format!(r#"[{raw:?},null,"all"]"#)),
        "-8: 'all' is not a valid sighash parameter."
    );
    // The last of the checks is the hash type's.
    assert_eq!(
        refused(&process, method, &format!(r#"[{raw:?},[1],"all"]"#)),
        "-22: expected object with {\"txid'\",\"vout\",\"scriptPubKey\"}"
    );
    let result = done(&process, method, &format!("[{raw:?}]"));
    assert_eq!(js(&result, "complete"), "false");
    assert_eq!(
        st(&result, "errors.0.error"),
        "Input not found or already spent"
    );

    let witness = "01000000000102fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f00000000494830450221008b9d1dc26ba6a9cb62127b02742fa9d754cd3bebf337f7a55d114c8e5cdd30be022040529b194ba3f9281a99f2b1c0a19c0489bc22ede944ccf4ecbab4cc618ef3ed01eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac000247304402203609e17b84f6a7d30c80bfa610b5b4542f32a8a0d5447a12fb1366d7f01cc44a0220573a954c4518331561406f90300e8f3358f51928d43c212a8caed02de67eebee0121025476c2e83188368da1ff3e292e7acafcdb3566bb0ad253f62fc70f07aeee635711000000";
    let result = done(&process, method, &format!("[{witness:?}]"));
    assert_eq!(js(&result, "complete"), "false");
    assert_eq!(len(at(&result, "errors")), 2);
    assert_eq!(js(&result, "errors.0.witness"), "[]");
    assert_eq!(
        js(&result, "errors.1.witness"),
        r#"["304402203609e17b84f6a7d30c80bfa610b5b4542f32a8a0d5447a12fb1366d7f01cc44a0220573a954c4518331561406f90300e8f3358f51928d43c212a8caed02de67eebee01","025476c2e83188368da1ff3e292e7acafcdb3566bb0ad253f62fc70f07aeee6357"]"#
    );

    done(&process, "encryptwallet", r#"["password"]"#);
    let locked = "-13: Error: Please enter the wallet passphrase with walletpassphrase first.";
    assert_eq!(refused(&process, method, &format!("[{raw:?}]")), locked);
    // What is no transaction is found before.
    assert!(refused(&process, method, r#"["00"]"#).starts_with("-22:"));
    done(&process, "walletpassphrase", r#"["password",10]"#);
    done(&process, method, &format!("[{raw:?}]"));
}

/// `core:test/functional/wallet_signrawtransactionwithwallet.py:162-178`: OP_1NEGATE is a push of the smallest size.
#[test]
fn one_negate() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let hex = "0200000001FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000044F024F9CFDFFFFFF01F0B9F505000000002321027777777777777777777777777777777777777777777777777777777777777777AC66030000";
    let previous = r#"[{"txid":"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF","vout":0,"scriptPubKey":"A914AE44AB6E9AA0B71F1CD2B453B69340E9BFBAEF6087","redeemScript":"4F9C","amount":1}]"#;
    let result = done(
        &process,
        "signrawtransactionwithwallet",
        &format!("[{hex:?},{previous}]"),
    );
    assert_eq!(js(&result, "complete"), "true");
}

/// `core:test/functional/wallet_signrawtransactionwithwallet.py:180-251`: an input that is signed already, with a lock that its sequence
/// or the lock time opens.
#[test]
fn inputs_with_locks() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    // OP_CHECKSEQUENCEVERIFY, OP_CHECKLOCKTIMEVERIFY; OP_DROP.
    for (number, op) in [(1, 0xb2), (100, 0xb1)] {
        let script = Script::new().int(number).op(op).op(0x75);
        let locked = fixture.chain.mine(
            &rbw_keys::script_for_destination(&Destination::WitnessV0ScriptHash(
                script.witness_id(),
            )),
            &[],
        );
        let own = coinbase(&fixture, &process, "bech32");
        let mut transaction = tx(
            &[out(&locked, 0), out(&own, 0)],
            &[(99 * COIN, new_address(&process, "").1)],
        );
        if number == 1 {
            transaction.inputs[0].sequence = 1;
        } else {
            transaction.lock_time = 100;
        }
        transaction.inputs[0].witness = vec![vec![0x51], script.as_bytes().to_vec()];
        assert_eq!(js(&sign(&process, &transaction), "complete"), "true");
        // One block less and it is not.
        if number == 1 {
            transaction.inputs[0].sequence = 0;
        } else {
            transaction.lock_time = 99;
        }
        let result = sign(&process, &transaction);
        assert_eq!(js(&result, "complete"), "false");
        assert_eq!(
            st(&result, "errors.0.error"),
            "Locktime requirement not satisfied"
        );
    }
}

/// `core:test/functional/wallet_signrawtransactionwithwallet.py:253-305`.
#[test]
fn previous_outputs() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let txid = "1d1d4e24ed99057e84c3f80fd8fbec79ed9e1acee37da269356ecea000000000";
    for kind in ["bech32", "p2sh-segwit", "legacy"] {
        let address = string(&process, "getnewaddress", &format!(r#"["",{kind:?}]"#));
        let info = done(&process, "getaddressinfo", &format!("[{address:?}]"));
        let script = st(&info, "scriptPubKey");
        let mut transaction = tx(
            &[OutPoint {
                txid: Txid::from_hex(txid).unwrap(),
                index: 3,
            }],
            &[(COIN, new_address(&process, "").1)],
        );
        transaction.inputs[0].sequence = 1000;
        let hex = encode_hex_tx(&transaction);
        let method = "signrawtransactionwithwallet";
        let full = format!(
            r#"[{hex:?},[{{"txid":{txid:?},"scriptPubKey":{script:?},"vout":3,"amount":1}}]]"#
        );
        assert_eq!(js(&done(&process, method, &full), "complete"), "true");
        let without_amount =
            format!(r#"[{hex:?},[{{"txid":{txid:?},"scriptPubKey":{script:?},"vout":3}}]]"#);
        if kind == "legacy" {
            let result = done(&process, method, &without_amount);
            assert_eq!(js(&result, "complete"), "true");
        } else {
            assert!(
                refused(&process, method, &without_amount).starts_with("-3: Missing amount for ")
            );
        }
        for (previous, text) in [
            (
                format!(r#"{{"txid":{txid:?},"scriptPubKey":{script:?},"amount":1}}"#),
                "-3: Missing vout",
            ),
            (
                format!(r#"{{"scriptPubKey":{script:?},"vout":3,"amount":1}}"#),
                "-3: Missing txid",
            ),
            (
                format!(r#"{{"txid":{txid:?},"vout":3,"amount":1}}"#),
                "-3: Missing scriptPubKey",
            ),
        ] {
            assert_eq!(
                refused(&process, method, &format!("[{hex:?},[{previous}]]")),
                text
            );
        }
    }
}

/// Whether input `index` of `signed` verifies, the inputs spending `spent`.
fn verifies(signed: &Transaction, spent: &[TxOut], index: usize) -> bool {
    let data = PrecomputedTransactionData::new(signed, spent.to_vec(), true).unwrap();
    let input = &signed.inputs[index];
    let checker = TransactionSignatureChecker::new(signed, index, spent[index].value, Some(&data));
    verify_script(
        &input.script_sig,
        &spent[index].script_pub_key,
        &input.witness,
        VerifyFlags::STANDARD,
        &checker,
    )
    .is_ok()
}

/// `spec/03b` WT-412: `signrawtransactionwithwallet` takes the outputs that the inputs spend from the node and from
/// `prevtxs`, as Core does (`core:src/wallet/rpc/spend.cpp:915-924`), and the node misstates an input that is not the
/// wallet's. The wallet's witness v0 signature signs its own amount only (BIP143) and is the same. Its taproot
/// signature signs every amount (BIP341) and is then good for no transaction with the real ones. Neither is an error,
/// as in Core, which checks only a signature that is not complete (`core:src/script/sign.cpp:1075`). The outputs are
/// the caller's, and nothing in the result is an amount. An amount in `prevtxs` is taken over the node's.
#[test]
fn a_foreign_input_the_node_misstates() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let theirs = fixture.chain.mine(&foreign(4), &[]);
    fixture.chain.deliver();
    let coin = out(&theirs, 0);
    let real = theirs.outputs[0].clone();
    let method = "signrawtransactionwithwallet";
    for kind in ["bech32", "bech32m"] {
        let own = coinbase(&fixture, &process, kind);
        let unsigned = tx(&[out(&own, 0), coin], &[(99 * COIN, foreign(3))]);
        let spent = [own.outputs[0].clone(), real.clone()];
        let signed = |params: &str| {
            let hex = encode_hex_tx(&unsigned);
            let result = done(&process, method, &format!("[{hex:?}{params}]"));
            assert_eq!(js(&result, "complete"), "false", "{kind}");
            assert_eq!(len(at(&result, "errors")), 1, "{kind}");
            assert_eq!(st(&result, "errors.0.txid"), coin.txid.to_string());
            let signed = decode_hex_tx(&st(&result, "hex"), false, true).unwrap();
            assert!(signed.outputs == unsigned.outputs);
            assert!(signed.inputs[1].witness.is_empty());
            signed
        };

        fixture.chain.misreport(coin, real.clone());
        let honest = signed("");
        assert!(verifies(&honest, &spent, 0), "{kind}");
        for by in [-40_000, COIN] {
            let said = TxOut {
                value: real.value + by,
                script_pub_key: real.script_pub_key.clone(),
            };
            fixture.chain.misreport(coin, said.clone());
            let lied = signed("");
            assert!(verifies(&lied, &[spent[0].clone(), said], 0), "{kind}");
            if kind == "bech32" {
                assert_eq!(lied.inputs[0].witness, honest.inputs[0].witness);
                assert!(verifies(&lied, &spent, 0));
            } else {
                assert_ne!(lied.inputs[0].witness, honest.inputs[0].witness);
                assert!(!verifies(&lied, &spent, 0), "{by}");
            }

            let previous = format!(
                r#",[{{"txid":"{}","vout":0,"scriptPubKey":"{}","amount":{}.{:08}}}]"#,
                coin.txid,
                hex_str(real.script_pub_key.as_bytes()),
                real.value / COIN,
                real.value % COIN
            );
            let given = signed(&previous);
            assert_eq!(given.inputs[0].witness, honest.inputs[0].witness, "{kind}");
            assert!(verifies(&given, &spent, 0), "{kind}");
        }
    }
}

fn psbt_text(transaction: &Transaction, version: PsbtVersion) -> String {
    PartiallySignedTransaction::new(transaction, version)
        .to_base64()
        .unwrap()
}

fn psbt_of(result: &Value) -> PartiallySignedTransaction {
    decode_base64_psbt(&st(result, "psbt")).unwrap()
}

fn process_psbt(process: &Process, psbt: &str, rest: &str) -> Value {
    done(process, "walletprocesspsbt", &format!("[{psbt:?}{rest}]"))
}

/// What a PSBT is filled with, how it is signed, and that this is what `signrawtransactionwithwallet` signs.
#[test]
fn a_psbt_is_filled_and_signed() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    for kind in ["legacy", "p2sh-segwit", "bech32"] {
        let unsigned = spend(&process, &coinbase(&fixture, &process, kind));
        for version in [PsbtVersion::V0, PsbtVersion::V2] {
            let psbt = psbt_text(&unsigned, version);

            let result = process_psbt(&process, &psbt, ",false");
            assert_eq!(js(&result, "complete"), "false");
            assert_eq!(len_of(&result), 2);
            let filled = psbt_of(&result);
            let input = &filled.inputs[0];
            assert!(input.non_witness_utxo.is_some() || !input.witness_utxo.is_null());
            assert_eq!(input.hd_keypaths.len(), 1);
            assert!(input.partial_sigs.is_empty());
            assert!(filled.outputs[0].hd_keypaths.is_empty());
            assert_eq!(filled.outputs[1].hd_keypaths.len(), 1);

            // Without where keys come from.
            let result = process_psbt(&process, &psbt, ",false,null,false");
            assert!(psbt_of(&result).inputs[0].hd_keypaths.is_empty());
            assert!(psbt_of(&result).outputs[1].hd_keypaths.is_empty());

            let result = process_psbt(&process, &psbt, ",true,null,true,false");
            assert_eq!(js(&result, "complete"), "false");
            let partly = psbt_of(&result);
            assert_eq!(partly.inputs[0].partial_sigs.len(), 1);
            assert!(!partly.inputs[0].is_signed());

            let result = process_psbt(&process, &psbt, "");
            assert_eq!(js(&result, "complete"), "true");
            assert!(psbt_of(&result).inputs[0].is_signed());
            let hex = st(&result, "hex");
            assert_eq!(hex, st(&sign(&process, &unsigned), "hex"));
            // `core:test/functional/rpc_psbt.py:1094-1099`
            let again = process_psbt(&process, &st(&result, "psbt"), "");
            assert_eq!(st(&again, "psbt"), st(&result, "psbt"));
            assert_eq!(st(&again, "hex"), hex);
        }
    }
    // A key that is spent with its tweak has its own fields.
    let unsigned = spend(&process, &coinbase(&fixture, &process, "bech32m"));
    let psbt = psbt_text(&unsigned, PsbtVersion::V2);
    let filled = psbt_of(&process_psbt(&process, &psbt, ",false"));
    assert_eq!(filled.inputs[0].tap_bip32_paths.len(), 1);
    let result = process_psbt(&process, &psbt, "");
    assert_eq!(st(&result, "hex"), st(&sign(&process, &unsigned), "hex"));
}

/// `core:test/functional/rpc_psbt.py:473-499`, `:784-796`, `:986`, `:1533`.
#[test]
fn errors_of_a_psbt() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let unsigned = spend(&process, &coinbase(&fixture, &process, "bech32"));
    let method = "walletprocesspsbt";
    assert_eq!(
        refused(&process, method, r#"["x"]"#),
        "-22: TX decode failed invalid base64"
    );
    let raw = rbw_coreutil::hex_str(b"no psbt!");
    assert!(refused(&process, method, &format!("[{raw:?}]")).starts_with("-22: TX decode failed "));
    let psbt = psbt_text(&unsigned, PsbtVersion::V2);
    assert_eq!(
        refused(&process, method, &format!(r#"[{psbt:?},true,"all"]"#)),
        "-8: 'all' is not a valid sighash parameter."
    );

    let mut typed = decode_base64_psbt(&psbt).unwrap();
    typed.inputs[0].sighash_type = Some(0x81);
    let typed = typed.to_base64().unwrap();
    for sighash in [
        r#""DEFAULT""#,
        r#""ALL""#,
        r#""NONE""#,
        r#""SINGLE""#,
        r#""NONE|ANYONECANPAY""#,
        r#""SINGLE|ANYONECANPAY""#,
        "null",
    ] {
        assert_eq!(
            refused(&process, method, &format!("[{typed:?},true,{sighash}]")),
            "-22: Specified sighash value does not match value stored in PSBT",
            "{sighash}"
        );
    }
    let result = process_psbt(&process, &typed, r#",true,"ALL|ANYONECANPAY""#);
    assert_eq!(js(&result, "complete"), "true");

    // An output that the previous transaction does not have.
    let mut broken = decode_base64_psbt(&psbt).unwrap();
    broken.inputs[0].prev_out = 2;
    let broken = broken.to_base64().unwrap();
    assert_eq!(
        refused(&process, method, &format!("[{broken:?}]")),
        "-25: Inputs missing or spent"
    );

    done(&process, "encryptwallet", r#"["password"]"#);
    assert_eq!(
        refused(&process, method, &format!("[{psbt:?}]")),
        "-13: Error: Please enter the wallet passphrase with walletpassphrase first."
    );
    assert_eq!(
        js(&process_psbt(&process, &psbt, ",false"), "complete"),
        "false"
    );
    done(&process, "walletpassphrase", r#"["password",10]"#);
    assert_eq!(js(&process_psbt(&process, &psbt, ""), "complete"), "true");
}

/// What the wallet knows nothing of stays as it is, and is not complete.
#[test]
fn a_psbt_of_somebody_else() {
    let fixture = Fixture::new();
    let process = fixture.wallet();
    let coinbase = fixture.chain.mine(&foreign(7), &[]);
    fixture.chain.deliver();
    let psbt = psbt_text(
        &tx(&[out(&coinbase, 0)], &[(COIN, foreign(8))]),
        PsbtVersion::V0,
    );
    let result = process_psbt(&process, &psbt, "");
    assert_eq!(st(&result, "psbt"), psbt);
    assert_eq!(js(&result, "complete"), "false");
}

// The vectors of `core:src/wallet/test/psbt_wallet_tests.cpp:29-74`.

const PREVIOUS: [&str; 2] = [
    "0200000000010158e87a21b56daf0c23be8e7070456c336f7cbaa5c8757924f545887bb2abdd7501000000171600145f275f436b09a8cc9a2eb2a2f528485c68a56323feffffff02d8231f1b0100000017a914aed962d6654f9a2b36608eb9d64d2b260db4f1118700c2eb0b0000000017a914b7f5faf40e3d40a5a459b1db3535f2b72fa921e88702483045022100a22edcc6e5bc511af4cc4ae0de0fcd75c7e04d8c1c3a8aa9d820ed4b967384ec02200642963597b9b1bc22c75e9f3e117284a962188bf5e8a74c895089046a20ad770121035509a48eb623e10aace8bfd0212fdb8a8e5af3c94b0b133b95e114cab89e4f7965000000",
    "0200000001aad73931018bd25f84ae400b68848be09db706eac2ac18298babee71ab656f8b0000000048473044022058f6fc7c6a33e1b31548d481c826c015bd30135aad42cd67790dab66d2ad243b02204a1ced2604c6735b6393e5b41691dd78b00f0c5942fb9f751856faa938157dba01feffffff0280f0fa020000000017a9140fb9463421696b82c833af241c78c17ddbde493487d0f20a270100000017a91429ca74f8a08f81999428185c97b5d852e4063f618765000000",
];

const DESCRIPTORS: [&str; 3] = [
    "sh(multi(2,KEY/0h/0h/0h,KEY/0h/0h/1h))",
    "sh(wsh(multi(2,KEY/0h/0h/2h,KEY/0h/0h/3h)))",
    "wpkh(KEY/0h/0h/*h)",
];

const PSBT: &str = "70736274ff01009a020000000258e87a21b56daf0c23be8e7070456c336f7cbaa5c8757924f545887bb2abdd750000000000ffffffff838d0427d0ec650a68aa46bb0b098aea4422c071b2ca78352a077959d07cea1d0100000000ffffffff0270aaf00800000000160014d85c2b71d0060b09c9886aeb815e50991dda124d00e1f5050000000016001400aea9a2e5f0f876a588df5546e8742d1d87008f000000000000000000";

const UPDATED: &str = "70736274ff01009a020000000258e87a21b56daf0c23be8e7070456c336f7cbaa5c8757924f545887bb2abdd750000000000ffffffff838d0427d0ec650a68aa46bb0b098aea4422c071b2ca78352a077959d07cea1d0100000000ffffffff0270aaf00800000000160014d85c2b71d0060b09c9886aeb815e50991dda124d00e1f5050000000016001400aea9a2e5f0f876a588df5546e8742d1d87008f00000000000100bb0200000001aad73931018bd25f84ae400b68848be09db706eac2ac18298babee71ab656f8b0000000048473044022058f6fc7c6a33e1b31548d481c826c015bd30135aad42cd67790dab66d2ad243b02204a1ced2604c6735b6393e5b41691dd78b00f0c5942fb9f751856faa938157dba01feffffff0280f0fa020000000017a9140fb9463421696b82c833af241c78c17ddbde493487d0f20a270100000017a91429ca74f8a08f81999428185c97b5d852e4063f6187650000000104475221029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f2102dab61ff49a14db6a7d02b0cd1fbb78fc4b18312b5b4e54dae4dba2fbfef536d752ae2206029583bf39ae0a609747ad199addd634fa6108559d6c5cd39b4c2183f1ab96e07f10d90c6a4f000000800000008000000080220602dab61ff49a14db6a7d02b0cd1fbb78fc4b18312b5b4e54dae4dba2fbfef536d710d90c6a4f0000008000000080010000800001008a020000000158e87a21b56daf0c23be8e7070456c336f7cbaa5c8757924f545887bb2abdd7501000000171600145f275f436b09a8cc9a2eb2a2f528485c68a56323feffffff02d8231f1b0100000017a914aed962d6654f9a2b36608eb9d64d2b260db4f1118700c2eb0b0000000017a914b7f5faf40e3d40a5a459b1db3535f2b72fa921e8876500000001012000c2eb0b0000000017a914b7f5faf40e3d40a5a459b1db3535f2b72fa921e88701042200208c2353173743b595dfb4a07b72ba8e42e3797da74e87fe7d9d7497e3b2028903010547522103089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc21023add904f3d6dcf59ddb906b0dee23529b7ffb9ed50e5e86151926860221f0e7352ae2206023add904f3d6dcf59ddb906b0dee23529b7ffb9ed50e5e86151926860221f0e7310d90c6a4f000000800000008003000080220603089dc10c7ac6db54f91329af617333db388cead0c231f723379d1b99030b02dc10d90c6a4f00000080000000800200008000220203a9a4c37f5996d3aa25dbac6b570af0650394492942460b354753ed9eeca5877110d90c6a4f000000800000008004000080002202027f6399757d2eff55a136ad02c684b1838b6556e5f1b6b34282a94b6b5005109610d90c6a4f00000080000000800500008000";

/// The key of [`DESCRIPTORS`], of the main chain as Core's is.
const MASTER: &str = "xprv9s21ZrQH143K2LE7W4Xf3jATf9jECxSb7wj91ZnmY4qEJrS66Qru9RFqq8xbkgT32ya6HqYJweFdJUEDf5Q6JFV7jMiUws7kQfe6Tv4RbfN";

/// `psbt_updater_test` (`core:src/wallet/test/psbt_wallet_tests.cpp:29-90`). The wallet is of regtest, as a wallet of the main chain takes
/// no private key: a PSBT says nothing of the chain.
#[test]
fn psbt_updater_test() {
    let (chain, host) = (PlayedChain::new(0), PlayedHost::new(1_000_000));
    let wallet = mock_wallet(&chain, &host);
    set_flag(&wallet, WalletFlags::DESCRIPTORS);
    for text in PREVIOUS {
        let bytes = try_parse_hex(text).unwrap();
        let previous = Transaction::unserialize(&mut Reader::new(&bytes), true).unwrap();
        wallet
            .lock_and(|st, state| {
                let inactive = TxState::Inactive { abandoned: false };
                state.add_to_wallet(st, &previous, inactive, None, false)
            })
            .unwrap();
    }
    let master = key_io::decode_ext_key(MASTER, &params::MAIN).unwrap();
    let master = key_io::encode_ext_key(&master, &params::REGTEST);
    for text in DESCRIPTORS {
        let range = if text.contains('*') {
            (0, 10, 0)
        } else {
            (0, 1, 1)
        };
        import(&wallet, &text.replace("KEY", master.expose()), range);
    }
    let fill = |psbt: &mut PartiallySignedTransaction, sign| {
        let options = PsbtFillOptions {
            sign,
            ..PsbtFillOptions::default()
        };
        wallet.lock_and(|st, state| state.fill_psbt(st, psbt, &options))
    };

    let mut psbt = decode_raw_psbt(&try_parse_hex(PSBT).unwrap()).unwrap();
    let filled = fill(&mut psbt, false).unwrap();
    assert!(!filled.complete);
    assert_eq!(hex_str(&psbt.to_bytes().unwrap()), UPDATED);

    let mut signed = psbt.clone();
    assert!(fill(&mut signed, true).unwrap().complete);

    psbt.inputs[0].prev_out = 2;
    assert_eq!(fill(&mut psbt, true), Err(PsbtError::MissingInputs.into()));
}
