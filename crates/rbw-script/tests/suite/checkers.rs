//! The signature checkers by themselves.

use std::cell::RefCell;

use rbw_keys::sighash::{
    PrecomputedTransactionData, SIGHASH_ALL, SIGHASH_ANYONECANPAY, SIGHASH_DEFAULT, SIGHASH_NONE,
    SIGHASH_SINGLE, Tapscript, annex_hash, schnorr_signature_hash,
};
use rbw_keys::transaction::SEQUENCE_FINAL;
use rbw_keys::{Key, OutPoint, Script, Transaction, TxIn, TxOut, XOnlyPubKey};
use rbw_script::{
    Annex, BaseSignatureChecker, DeferringSignatureChecker, ExecutionData, LOCKTIME_THRESHOLD,
    SEQUENCE_LOCKTIME_DISABLE_FLAG, SEQUENCE_LOCKTIME_MASK, SEQUENCE_LOCKTIME_TYPE_FLAG,
    ScriptError, SigVersion, SignatureChecker, TransactionSignatureChecker, VerifyFlags,
    verify_script,
};

use crate::rng::Rng;
use crate::support::{multisig, p2wpkh, p2wsh, random_key, sign_legacy, sign_witness_v0};

const SIG_VERSIONS: [SigVersion; 4] = [
    SigVersion::Base,
    SigVersion::WitnessV0,
    SigVersion::Taproot,
    SigVersion::Tapscript,
];

/// Two inputs and one output.
fn transaction() -> Transaction {
    let input = |index| TxIn {
        prevout: OutPoint {
            index,
            ..OutPoint::default()
        },
        ..TxIn::default()
    };
    Transaction {
        version: 2,
        inputs: vec![input(0), input(1)],
        outputs: vec![TxOut {
            value: 5,
            script_pub_key: Script::new().int(1),
        }],
        lock_time: 0,
    }
}

#[test]
fn constants() {
    assert_eq!(LOCKTIME_THRESHOLD, 500_000_000);
    assert_eq!(SEQUENCE_LOCKTIME_DISABLE_FLAG, 0x8000_0000);
    assert_eq!(SEQUENCE_LOCKTIME_TYPE_FLAG, 0x0040_0000);
    assert_eq!(SEQUENCE_LOCKTIME_MASK, 0x0000_ffff);
}

#[test]
fn check_lock_time() {
    let check = |lock_time: u32, sequence: u32, operand: i64| {
        let mut transaction = transaction();
        transaction.lock_time = lock_time;
        transaction.inputs[0].sequence = sequence;
        TransactionSignatureChecker::new(&transaction, 0, 0, None).check_lock_time(operand)
    };
    for (lock_time, operand, expected) in [
        (0, 0, true),
        (0, 1, false),
        (100, 99, true),
        (100, 100, true),
        (100, 101, false),
        // Heights and times.
        (499_999_999, 499_999_999, true),
        (499_999_999, 0, true),
        (499_999_999, 500_000_000, false),
        (500_000_000, 499_999_999, false),
        (500_000_000, 0, false),
        (500_000_000, 500_000_000, true),
        (500_000_000, 500_000_001, false),
        (u32::MAX, 500_000_000, true),
        (u32::MAX, i64::from(u32::MAX), true),
        (u32::MAX, i64::from(u32::MAX) + 1, false),
        (u32::MAX, i64::MAX, false),
        // The interpreter never asks for a negative one.
        (0, -1, true),
        (0, i64::MIN, true),
    ] {
        assert_eq!(
            check(lock_time, 0, operand),
            expected,
            "{lock_time} {operand}"
        );
        assert_eq!(check(lock_time, SEQUENCE_FINAL - 1, operand), expected);
        // The sequence has to be another than the final one.
        assert!(!check(lock_time, SEQUENCE_FINAL, operand));
    }
    // It is this input's sequence that counts.
    let mut transaction = transaction();
    transaction.inputs[0].sequence = SEQUENCE_FINAL;
    transaction.inputs[1].sequence = 0;
    let check =
        |index| TransactionSignatureChecker::new(&transaction, index, 0, None).check_lock_time(0);
    assert!(!check(0) && check(1) && !check(2) && !check(usize::MAX));
}

#[test]
fn check_sequence() {
    let check = |version: u32, sequence: u32, operand: i64| {
        let mut transaction = transaction();
        transaction.version = version;
        transaction.inputs[1].sequence = sequence;
        TransactionSignatureChecker::new(&transaction, 1, 0, None).check_sequence(operand)
    };
    const TYPE: i64 = 1 << 22;
    for (sequence, operand, expected) in [
        (0, 0, true),
        (0, 1, false),
        (5, 4, true),
        (5, 5, true),
        (5, 6, false),
        (0xffff, 0xffff, true),
        // Bits without a meaning are left out on both sides.
        (0x7fbf_0005, 5, true),
        (5, 0x7fbf_0005, true),
        (0x0001_0000, 1, false),
        (5, 0x0001_0005, true),
        (5, 1 << 40 | 5, true),
        // Blocks and units of 512 seconds.
        (0x0040_0005, 5, false),
        (5, TYPE | 5, false),
        (5, TYPE, false),
        (0x0040_0005, TYPE | 5, true),
        (0x0040_0005, TYPE | 4, true),
        (0x0040_0005, TYPE | 6, false),
        (0x0040_0000, TYPE, true),
        // The bit that switches it off, in the input. The operand's is the opcode's to look at.
        (0x8000_0005, 5, false),
        (SEQUENCE_FINAL, 0, false),
        (0x8000_0000, 0, false),
        (5, 0x8000_0005, true),
    ] {
        let here = format!("{sequence:x} {operand:x}");
        assert_eq!(check(2, sequence, operand), expected, "{here}");
        assert_eq!(check(3, sequence, operand), expected, "{here}");
        assert_eq!(check(u32::MAX, sequence, operand), expected, "{here}");
        // BIP68 is of version 2. The version has no sign.
        assert!(!check(1, sequence, operand) && !check(0, sequence, operand));
    }
    let transaction = transaction();
    for index in [2, usize::MAX] {
        let checker = TransactionSignatureChecker::new(&transaction, index, 0, None);
        assert!(!checker.check_sequence(0));
    }
}

#[test]
fn check_ecdsa_signature() {
    let mut rng = Rng::new(10);
    let transaction = transaction();
    let script = Script::new().int(7);
    let other_script = Script::new().int(8);
    for compressed in [true, false] {
        let key = random_key(&mut rng, compressed);
        let other = random_key(&mut rng, compressed).pub_key();
        let public = key.pub_key();
        for hash_type in [SIGHASH_ALL, SIGHASH_NONE, SIGHASH_SINGLE, 0, 0x50, 0xff]
            .into_iter()
            .flat_map(|hash_type| [hash_type, hash_type | SIGHASH_ANYONECANPAY])
        {
            for index in [0, 1] {
                let base = sign_legacy(&key, &script, &transaction, index, hash_type);
                let v0 = sign_witness_v0(&key, &script, &transaction, index, hash_type, 9);
                let data = PrecomputedTransactionData::new(&transaction, Vec::new(), true).unwrap();
                for data in [None, Some(&data)] {
                    let checker = |index, amount| {
                        TransactionSignatureChecker::new(&transaction, index, amount, data)
                    };
                    for (signature, version) in
                        [(&base, SigVersion::Base), (&v0, SigVersion::WitnessV0)]
                    {
                        let check = |pub_key, script, checker: TransactionSignatureChecker<'_>| {
                            checker.check_ecdsa_signature(signature, pub_key, script, version)
                        };
                        let pub_key = public.as_bytes();
                        assert!(check(pub_key, &script, checker(index, 9)));
                        assert!(!check(other.as_bytes(), &script, checker(index, 9)));
                        assert!(!check(&pub_key[1..], &script, checker(index, 9)));
                        assert!(!check(&[], &script, checker(index, 9)));
                        // The amount is in the hash of version 0 only, and has to be known there.
                        let base = version == SigVersion::Base;
                        assert_eq!(check(pub_key, &script, checker(index, 8)), base);
                        assert_eq!(check(pub_key, &script, checker(index, -1)), base);
                        // `SINGLE` without an output signs nothing but the number 1, before segwit.
                        let one = base && hash_type & 0x1f == SIGHASH_SINGLE && index == 1;
                        assert_eq!(check(pub_key, &other_script, checker(index, 9)), one);
                        for index in [2, usize::MAX] {
                            assert!(!check(pub_key, &script, checker(index, 9)));
                        }
                        // The wrong hash, and versions that have no such signatures.
                        for wrong in SIG_VERSIONS {
                            let valid = checker(index, 9)
                                .check_ecdsa_signature(signature, pub_key, &script, wrong);
                            assert_eq!(valid, wrong == version);
                        }
                    }
                }
            }
        }
        // An empty signature, one that is only a hash type, and one whose hash type is not the one it was made with.
        let checker = TransactionSignatureChecker::new(&transaction, 0, 9, None);
        let mut signature = sign_legacy(&key, &script, &transaction, 0, SIGHASH_ALL);
        signature.pop();
        for wrong in [vec![], vec![1], [&signature[..], &[2]].concat(), signature] {
            assert!(!checker.check_ecdsa_signature(
                &wrong,
                public.as_bytes(),
                &script,
                SigVersion::Base
            ));
        }
    }
}

/// The execution data of a key path without an annex.
fn key_path() -> ExecutionData {
    ExecutionData {
        annex: Annex::Absent,
        ..ExecutionData::default()
    }
}

/// The execution data of a tapscript.
fn script_path(annex: Annex, leaf: [u8; 32], position: u32) -> ExecutionData {
    ExecutionData {
        tapleaf_hash: Some(leaf),
        code_separator_position: Some(position),
        annex,
        validation_weight_left: Some(0),
    }
}

/// The outputs that the two inputs spend.
fn spent_outputs() -> Vec<TxOut> {
    [(6, 1), (7, 2)]
        .map(|(value, script)| TxOut {
            value,
            script_pub_key: Script::new().int(script),
        })
        .to_vec()
}

#[test]
fn check_schnorr_signature() {
    let mut rng = Rng::new(11);
    let key = random_key(&mut rng, true);
    let public = XOnlyPubKey::from_pub_key(&key.pub_key()).unwrap();
    let other = XOnlyPubKey::from_pub_key(&random_key(&mut rng, true).pub_key()).unwrap();
    let transaction = transaction();
    let data = PrecomputedTransactionData::new(&transaction, spent_outputs(), true).unwrap();
    let annex = annex_hash(&[0x50, 1]);
    let mut leaf_and_position = Tapscript::new([3; 32]);
    leaf_and_position.code_separator_position = 4;

    for hash_type in [
        SIGHASH_DEFAULT,
        SIGHASH_ALL,
        SIGHASH_NONE,
        SIGHASH_SINGLE,
        SIGHASH_ALL | SIGHASH_ANYONECANPAY,
        SIGHASH_NONE | SIGHASH_ANYONECANPAY,
        SIGHASH_SINGLE | SIGHASH_ANYONECANPAY,
    ] {
        let sign = |index, annex, tapscript| {
            let hash =
                schnorr_signature_hash(&transaction, index, hash_type, &data, annex, tapscript)?;
            let mut signature = key.sign_schnorr(&hash, None, &[0; 32]).unwrap().to_vec();
            if hash_type != SIGHASH_DEFAULT {
                signature.push(hash_type);
            }
            Some(signature)
        };
        let check_of = |index, signature: &[u8], key, version, execution: &ExecutionData| {
            TransactionSignatureChecker::new(&transaction, index, 0, Some(&data))
                .check_schnorr_signature(signature, key, version, execution)
        };
        for index in [0, 1] {
            let Some(signature) = sign(index, None, None) else {
                // The second input has no output.
                assert!(index == 1 && hash_type & 3 == SIGHASH_SINGLE);
                let signature = [vec![1; 64], vec![hash_type]].concat();
                let result = check_of(index, &signature, &public, SigVersion::Taproot, &key_path());
                assert_eq!(result, Err(Some(ScriptError::SchnorrSigHashType)));
                continue;
            };
            let with_annex = sign(index, Some(&annex), None).unwrap();
            let of_script = sign(index, None, Some(&leaf_and_position)).unwrap();
            let check = |signature: &[u8], key, version, execution: &ExecutionData| {
                check_of(index, signature, key, version, execution)
            };
            let invalid = Err(Some(ScriptError::SchnorrSig));
            let present = ExecutionData {
                annex: Annex::Present(annex),
                ..ExecutionData::default()
            };
            let taproot = SigVersion::Taproot;
            assert_eq!(check(&signature, &public, taproot, &key_path()), Ok(()));
            assert_eq!(check(&signature, &other, taproot, &key_path()), invalid);
            assert_eq!(check(&signature, &public, taproot, &present), invalid);
            assert_eq!(check(&with_annex, &public, taproot, &present), Ok(()));
            assert_eq!(check(&with_annex, &public, taproot, &key_path()), invalid);
            // What a tapscript has is not in the hash of a key path.
            let execution = script_path(Annex::Absent, [3; 32], 4);
            assert_eq!(check(&signature, &public, taproot, &execution), Ok(()));
            let tapscript = SigVersion::Tapscript;
            assert_eq!(check(&of_script, &public, tapscript, &execution), Ok(()));
            assert_eq!(check(&signature, &public, tapscript, &execution), invalid);
            assert_eq!(check(&of_script, &public, taproot, &execution), invalid);
            for wrong in [
                script_path(Annex::Absent, [4; 32], 4),
                script_path(Annex::Absent, [3; 32], 5),
                script_path(Annex::Absent, [3; 32], u32::MAX),
                script_path(Annex::Present(annex), [3; 32], 4),
            ] {
                assert_eq!(check(&of_script, &public, tapscript, &wrong), invalid);
            }

            // Sizes, before anything else.
            let nothing = TransactionSignatureChecker::new(&transaction, 9, 0, None);
            for size in (0..64).chain(66..70) {
                let mut wrong = signature.clone();
                wrong.resize(size, 1);
                let expected = Err(Some(ScriptError::SchnorrSigSize));
                assert_eq!(check(&wrong, &public, taproot, &key_path()), expected);
                let unknown = ExecutionData::default();
                let result = nothing.check_schnorr_signature(&wrong, &public, taproot, &unknown);
                assert_eq!(result, expected);
            }
            // A hash type of 0 is written by leaving it out.
            let explicit = [&signature[..64], &[0]].concat();
            let expected = Err(Some(ScriptError::SchnorrSigHashType));
            assert_eq!(check(&explicit, &public, taproot, &key_path()), expected);
            let result = nothing.check_schnorr_signature(&explicit, &public, taproot, &key_path());
            assert_eq!(result, expected);
            for wrong in [4, 0x50, 0x80, 0x84, 0xff] {
                let wrong = [&signature[..64], &[wrong]].concat();
                assert_eq!(check(&wrong, &public, taproot, &key_path()), expected);
            }

            // Without the data the checker refuses and says nothing.
            let without = TransactionSignatureChecker::new(&transaction, index, 0, None);
            let result = without.check_schnorr_signature(&signature, &public, taproot, &key_path());
            assert_eq!(result, Err(None));
            // With the data of a transaction whose spent outputs are not known, there is no hash.
            let little = PrecomputedTransactionData::new(&transaction, Vec::new(), true).unwrap();
            let without = TransactionSignatureChecker::new(&transaction, index, 0, Some(&little));
            let result = without.check_schnorr_signature(&signature, &public, taproot, &key_path());
            assert_eq!(result, expected);

            // Where Core asserts.
            let unknown = Err(Some(ScriptError::UnknownError));
            for index in [2, usize::MAX] {
                let result = check_of(index, &signature, &public, taproot, &key_path());
                assert_eq!(result, unknown);
            }
            let default = ExecutionData::default();
            assert_eq!(check(&signature, &public, taproot, &default), unknown);
            for version in [SigVersion::Base, SigVersion::WitnessV0] {
                assert_eq!(check(&signature, &public, version, &key_path()), unknown);
            }
            let whole = script_path(Annex::Absent, [3; 32], 4);
            for part in [
                ExecutionData {
                    annex: Annex::Unknown,
                    ..whole.clone()
                },
                ExecutionData {
                    tapleaf_hash: None,
                    ..whole.clone()
                },
                ExecutionData {
                    code_separator_position: None,
                    ..whole
                },
            ] {
                assert_eq!(check(&of_script, &public, tapscript, &part), unknown);
            }
        }
    }
}

#[test]
fn base_refuses_everything() {
    let checker = BaseSignatureChecker;
    for version in SIG_VERSIONS {
        assert!(!checker.check_ecdsa_signature(&[1], &[2; 33], &Script::new(), version));
        assert_eq!(
            checker.check_schnorr_signature(
                &[1; 64],
                &XOnlyPubKey::NUMS_H,
                version,
                &ExecutionData::default()
            ),
            Err(None)
        );
    }
    assert!(!checker.check_lock_time(0) && !checker.check_sequence(0));
}

/// A checker that remembers what it was asked, and answers as it is told.
struct Told {
    yes: bool,
    asked: RefCell<Vec<String>>,
}

impl Told {
    fn remember(&self, question: String) -> bool {
        self.asked.borrow_mut().push(question);
        self.yes
    }
}

impl SignatureChecker for Told {
    fn check_ecdsa_signature(
        &self,
        signature: &[u8],
        pub_key: &[u8],
        script_code: &Script,
        sig_version: SigVersion,
    ) -> bool {
        self.remember(format!(
            "ecdsa {signature:?} {pub_key:?} {} {sig_version:?}",
            script_code.len()
        ))
    }

    fn check_schnorr_signature(
        &self,
        signature: &[u8],
        pub_key: &XOnlyPubKey,
        sig_version: SigVersion,
        execution_data: &ExecutionData,
    ) -> Result<(), Option<ScriptError>> {
        let weight = execution_data.validation_weight_left;
        if self.remember(format!(
            "schnorr {signature:?} {} {sig_version:?} {weight:?}",
            pub_key.0[0]
        )) {
            Ok(())
        } else {
            Err(Some(ScriptError::SchnorrSig))
        }
    }

    fn check_lock_time(&self, lock_time: i64) -> bool {
        self.remember(format!("lock time {lock_time}"))
    }

    fn check_sequence(&self, sequence: i64) -> bool {
        self.remember(format!("sequence {sequence}"))
    }
}

/// `DeferringSignatureChecker` asks the other checker all four questions, and gives its answers.
#[test]
fn deferring() {
    for yes in [true, false] {
        let told = Told {
            yes,
            asked: RefCell::default(),
        };
        let checker = DeferringSignatureChecker::new(&told);
        let script = Script::new().int(1).int(2);
        assert_eq!(
            checker.check_ecdsa_signature(&[1], &[2], &script, SigVersion::WitnessV0),
            yes
        );
        let execution = script_path(Annex::Absent, [3; 32], 4);
        let key = XOnlyPubKey([9; 32]);
        let result = checker.check_schnorr_signature(&[5], &key, SigVersion::Tapscript, &execution);
        assert_eq!(result.is_ok(), yes);
        assert_eq!(
            result.err(),
            (!yes).then_some(Some(ScriptError::SchnorrSig))
        );
        assert_eq!(checker.check_lock_time(6), yes);
        assert_eq!(checker.check_sequence(7), yes);
        assert_eq!(
            told.asked.take(),
            [
                "ecdsa [1] [2] 2 WitnessV0",
                "schnorr [5] 9 Tapscript Some(0)",
                "lock time 6",
                "sequence 7",
            ]
        );
    }
}

/// `SignatureExtractorChecker` (`core:src/script/sign.cpp:820-837`), as signing code will write it: a checker that keeps the
/// signatures that are valid.
struct Extractor<'a> {
    checker: DeferringSignatureChecker<'a>,
    found: RefCell<Vec<(Vec<u8>, Vec<u8>)>>,
}

impl SignatureChecker for Extractor<'_> {
    fn check_ecdsa_signature(
        &self,
        signature: &[u8],
        pub_key: &[u8],
        script_code: &Script,
        sig_version: SigVersion,
    ) -> bool {
        let valid =
            self.checker
                .check_ecdsa_signature(signature, pub_key, script_code, sig_version);
        if valid {
            let found = (pub_key.to_vec(), signature.to_vec());
            self.found.borrow_mut().push(found);
        }
        valid
    }

    fn check_schnorr_signature(
        &self,
        signature: &[u8],
        pub_key: &XOnlyPubKey,
        sig_version: SigVersion,
        execution_data: &ExecutionData,
    ) -> Result<(), Option<ScriptError>> {
        self.checker
            .check_schnorr_signature(signature, pub_key, sig_version, execution_data)
    }

    fn check_lock_time(&self, lock_time: i64) -> bool {
        self.checker.check_lock_time(lock_time)
    }

    fn check_sequence(&self, sequence: i64) -> bool {
        self.checker.check_sequence(sequence)
    }
}

#[test]
fn extractor() {
    let mut rng = Rng::new(12);
    let keys: Vec<Key> = (0..3).map(|_| random_key(&mut rng, true)).collect();
    let public: Vec<_> = keys.iter().map(Key::pub_key).collect();
    let script = multisig(2, &public);
    let transaction = transaction();
    let sign = |key| sign_witness_v0(key, &script, &transaction, 0, SIGHASH_ALL, 6);
    let signatures = [sign(&keys[0]), sign(&keys[2])];
    let checker = TransactionSignatureChecker::new(&transaction, 0, 6, None);
    let extract = |output: &Script, witness: &[Vec<u8>]| {
        let extractor = Extractor {
            checker: DeferringSignatureChecker::new(&checker),
            found: RefCell::default(),
        };
        let result = verify_script(
            &Script::new(),
            output,
            witness,
            VerifyFlags::STANDARD,
            &extractor,
        );
        (result, extractor.found.into_inner())
    };
    let pair = |i: usize, signature: &[u8]| (public[i].as_bytes().to_vec(), signature.to_vec());

    let witness = [
        vec![],
        signatures[0].clone(),
        signatures[1].clone(),
        script.as_bytes().to_vec(),
    ];
    let (result, found) = extract(&p2wsh(&script), &witness);
    assert_eq!(result, Ok(()));
    assert!(found == [pair(2, &signatures[1]), pair(0, &signatures[0])]);

    // A multisig that is not complete shows the signatures it has.
    let witness = [
        vec![],
        vec![],
        signatures[1].clone(),
        script.as_bytes().to_vec(),
    ];
    let (result, found) = extract(&p2wsh(&script), &witness);
    assert!(result.is_err());
    assert!(found == [pair(2, &signatures[1])]);

    // One key.
    let code = crate::support::p2pkh(&public[0]);
    let signature = sign_witness_v0(&keys[0], &code, &transaction, 0, SIGHASH_ALL, 6);
    let witness = [signature.clone(), public[0].as_bytes().to_vec()];
    let (result, found) = extract(&p2wpkh(&public[0]), &witness);
    assert_eq!(result, Ok(()));
    assert!(found == [pair(0, &signature)]);
}
