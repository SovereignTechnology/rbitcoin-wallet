//! `core:src/test/transaction_tests.cpp` as far as it runs scripts: `tx_valid`, `tx_invalid`, and the part of `test_witness`
//! that checks signatures.
//!
//! Not ported: `test_big_witness_transaction`, which is about threads, and the tests of standardness, sigop counts and
//! lock times of whole transactions. `CheckTransaction` is here, for `tx_invalid`, and not in the crate.

use std::collections::{BTreeMap, BTreeSet};

use rbw_json::Value;
use rbw_keys::amount::{MAX_MONEY, money_range};
use rbw_keys::opcode::OP_CHECKSIG;
use rbw_keys::serialize::Reader;
use rbw_keys::sighash::{PrecomputedTransactionData, SIGHASH_ALL};
use rbw_keys::{Key, OutPoint, Script, Transaction, TxIn, TxOut, Txid};
use rbw_script::{ScriptError, TransactionSignatureChecker, VerifyFlags, verify_script};

use crate::rng::Rng;
use crate::support::{
    Stack, is_valid_combination, multisig, p2pkh, p2sh, p2wpkh, p2wsh, parse_flags, parse_script,
    random_flags, random_key, sign_legacy, sign_witness_v0, verify_input,
};
use crate::vectors::{elements, hex, load, text};

/// `CheckTransaction` (`core:src/consensus/tx_check.cpp:19-68`): its reject reason.
fn check_transaction(transaction: &Transaction) -> Result<(), &'static str> {
    if transaction.inputs.is_empty() {
        return Err("bad-txns-vin-empty");
    }
    if transaction.outputs.is_empty() {
        return Err("bad-txns-vout-empty");
    }
    if transaction.to_bytes_without_witness().len() * 4 > 4_000_000 {
        return Err("bad-txns-oversize");
    }
    let mut total = 0;
    for output in &transaction.outputs {
        if output.value < 0 {
            return Err("bad-txns-vout-negative");
        }
        if output.value > MAX_MONEY {
            return Err("bad-txns-vout-toolarge");
        }
        total += output.value;
        if !money_range(total) {
            return Err("bad-txns-txouttotal-toolarge");
        }
    }
    let mut seen = BTreeSet::new();
    for input in &transaction.inputs {
        if !seen.insert(input.prevout) {
            return Err("bad-txns-inputs-duplicate");
        }
    }
    if transaction.is_coin_base() {
        if !(2..=100).contains(&transaction.inputs[0].script_sig.len()) {
            return Err("bad-cb-length");
        }
    } else if transaction
        .inputs
        .iter()
        .any(|input| input.prevout.is_null())
    {
        return Err("bad-txns-prevout-null");
    }
    Ok(())
}

/// `TrimFlags` (`core:src/test/transaction_tests.cpp:123-132`).
fn trim_flags(mut flags: VerifyFlags) -> VerifyFlags {
    if !flags.any(VerifyFlags::P2SH) {
        flags = flags & !VerifyFlags::WITNESS;
    }
    if !flags.any(VerifyFlags::WITNESS) {
        flags = flags & !VerifyFlags::CLEANSTACK;
    }
    assert!(is_valid_combination(flags));
    flags
}

/// `FillFlags` (`core:src/test/transaction_tests.cpp:134-143`).
fn fill_flags(mut flags: VerifyFlags) -> VerifyFlags {
    if flags.any(VerifyFlags::CLEANSTACK) {
        flags = flags | VerifyFlags::WITNESS;
    }
    if flags.any(VerifyFlags::WITNESS) {
        flags = flags | VerifyFlags::P2SH;
    }
    assert!(is_valid_combination(flags));
    flags
}

/// `ExcludeIndividualFlags` (`core:src/test/transaction_tests.cpp:145-159`).
fn exclude_individual_flags(flags: VerifyFlags) -> Vec<VerifyFlags> {
    let combinations: BTreeSet<u64> = VerifyFlags::all()
        .iter()
        .map(|(_, flag)| trim_flags(flags & !*flag))
        .filter(|without| *without != flags)
        .map(VerifyFlags::bits)
        .collect();
    combinations
        .into_iter()
        .map(VerifyFlags::from_bits)
        .collect()
}

/// One transaction of a file.
struct Case {
    line: usize,
    transaction: Transaction,
    scripts: BTreeMap<OutPoint, Script>,
    values: BTreeMap<OutPoint, i64>,
    data: PrecomputedTransactionData,
    /// The flags, as text.
    flags: String,
}

impl Case {
    /// `None` for a comment.
    fn read(line: usize, test: &Value) -> Option<Self> {
        if !test.at(0).is_array() {
            return None;
        }
        let [inputs, transaction, flags] = elements(test) else {
            panic!("line {line}");
        };
        let mut scripts = BTreeMap::new();
        let mut values = BTreeMap::new();
        for input in elements(inputs) {
            let (txid, index, script, value) = match elements(input) {
                [txid, index, script] => (txid, index, script, None),
                [txid, index, script, value] => (txid, index, script, Some(value)),
                _ => panic!("line {line}"),
            };
            // -1 is the index of a null outpoint.
            let index = index.get_int::<i64>().unwrap();
            let prevout = OutPoint {
                txid: Txid::from_hex(text(txid)).unwrap(),
                index: i32::try_from(index).unwrap().cast_unsigned(),
            };
            scripts.insert(prevout, parse_script(text(script)));
            if let Some(value) = value {
                values.insert(prevout, value.get_int::<i64>().unwrap());
            }
        }
        let bytes = hex(text(transaction));
        let transaction = Transaction::unserialize(&mut Reader::new(&bytes), true).unwrap();
        let data = PrecomputedTransactionData::new(&transaction, Vec::new(), false).unwrap();
        Some(Self {
            line,
            transaction,
            scripts,
            values,
            data,
            flags: text(flags).to_owned(),
        })
    }

    /// `CheckTxScripts` (`core:src/test/transaction_tests.cpp:85-119`): whether every input passes.
    fn passes(&self, flags: VerifyFlags) -> bool {
        self.transaction
            .inputs
            .iter()
            .enumerate()
            .all(|(index, input)| {
                let amount = self.values.get(&input.prevout).copied().unwrap_or(0);
                let checker = TransactionSignatureChecker::new(
                    &self.transaction,
                    index,
                    amount,
                    Some(&self.data),
                );
                let result = verify_script(
                    &input.script_sig,
                    &self.scripts[&input.prevout],
                    &input.witness,
                    flags,
                    &checker,
                );
                assert_ne!(result, Err(ScriptError::Ok), "line {}", self.line);
                result.is_ok()
            })
    }
}

fn cases(file: &str) -> Vec<Case> {
    elements(&load(file))
        .iter()
        .enumerate()
        .filter_map(|(line, test)| Case::read(line, test))
        .collect()
}

#[test]
fn tx_valid() {
    let cases = cases("tx_valid.json");
    assert_eq!(cases.len(), 121);
    let mut rng = Rng::new(1);
    let mut strict = 0;
    for case in &cases {
        let line = case.line;
        assert_eq!(check_transaction(&case.transaction), Ok(()), "line {line}");
        // The flags of this file are the ones that are left out.
        let left_out = parse_flags(&case.flags);
        assert_eq!(!left_out, fill_flags(!left_out), "line {line}");
        assert!(case.passes(!left_out), "line {line}");

        for (name, flag) in VerifyFlags::all() {
            let flags = trim_flags(!(left_out | *flag));
            assert!(case.passes(flags), "line {line} without {name}");
            let flags = trim_flags(!(left_out | random_flags(&mut rng)));
            assert!(case.passes(flags), "line {line} with {flags:?}");
        }

        // "Check that flags are maximal": with one flag more it fails.
        for without in exclude_individual_flags(left_out) {
            assert!(!case.passes(!without), "line {line} without {without:?}");
            strict += 1;
        }
    }
    assert_eq!(strict, 102);
}

#[test]
fn tx_invalid() {
    let cases = cases("tx_invalid.json");
    assert_eq!(cases.len(), 93);
    let mut rng = Rng::new(2);
    let (mut bad, mut strict) = (0, 0);
    for case in &cases {
        let line = case.line;
        let reason = check_transaction(&case.transaction);
        assert_eq!(reason.is_err(), case.flags == "BADTX", "line {line}");
        if reason.is_err() {
            bad += 1;
            continue;
        }
        let flags = parse_flags(&case.flags);
        assert_eq!(flags, fill_flags(flags), "line {line}");
        assert!(!case.passes(flags), "line {line}");

        for (name, flag) in VerifyFlags::all() {
            assert!(
                !case.passes(fill_flags(flags | *flag)),
                "line {line} with {name}"
            );
            let more = fill_flags(flags | random_flags(&mut rng));
            assert!(!case.passes(more), "line {line} with {more:?}");
        }

        // "Check that flags are minimal": with one flag less it passes.
        for without in exclude_individual_flags(flags) {
            assert!(case.passes(without), "line {line} with {without:?}");
            strict += 1;
        }
    }
    assert_eq!((bad, strict), (9, 89));
}

/// The transaction of `CreateCreditAndSpend` (`core:src/test/transaction_tests.cpp:419-456`), before it is signed. It spends
/// the null outpoint: nothing here asks for the transaction before.
fn spend() -> Transaction {
    Transaction {
        version: 1,
        inputs: vec![TxIn::default()],
        outputs: vec![TxOut {
            value: 1,
            script_pub_key: Script::new(),
        }],
        lock_time: 0,
    }
}

/// How an output is spent in `test_witness`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    Bare,
    P2sh,
    Witness,
    P2shWitness,
}

const FORMS: [Form; 4] = [Form::Bare, Form::P2sh, Form::Witness, Form::P2shWitness];

/// The four sets of flags of `test_witness`.
const FLAGS: [VerifyFlags; 4] = [
    VerifyFlags::NONE,
    VerifyFlags::P2SH,
    VerifyFlags::P2SH.union(VerifyFlags::WITNESS),
    VerifyFlags::STANDARD,
];

impl Form {
    /// Whether these flags make the interpreter look at the signatures.
    fn is_checked(self, flags: VerifyFlags) -> bool {
        match self {
            Self::Bare => true,
            Self::P2sh => flags.any(VerifyFlags::P2SH),
            Self::Witness | Self::P2shWitness => flags.any(VerifyFlags::WITNESS),
        }
    }

    /// The output and the transaction that spends it, of the script and the program and of the elements that satisfy
    /// the script.
    fn spend(self, script: &Script, program: &Script, stack: &[Vec<u8>]) -> (Script, Transaction) {
        let mut transaction = spend();
        let input = &mut transaction.inputs[0];
        let pushed = stack
            .iter()
            .fold(Script::new(), |script, element| script.data(element));
        let output = match self {
            Self::Bare => {
                input.script_sig = pushed;
                script.clone()
            }
            Self::P2sh => {
                input.script_sig = pushed.data(script.as_bytes());
                p2sh(script)
            }
            Self::Witness => {
                input.witness = stack.to_vec();
                program.clone()
            }
            Self::P2shWitness => {
                input.witness = stack.to_vec();
                input.script_sig = Script::new().data(program.as_bytes());
                p2sh(program)
            }
        };
        (output, transaction)
    }

    /// A signature of the script.
    fn sign(self, key: &Key, script: &Script) -> Vec<u8> {
        match self {
            Self::Bare | Self::P2sh => sign_legacy(key, script, &spend(), 0, SIGHASH_ALL),
            Self::Witness | Self::P2shWitness => {
                sign_witness_v0(key, script, &spend(), 0, SIGHASH_ALL, 1)
            }
        }
    }
}

fn verify(
    output: &Script,
    transaction: &Transaction,
    flags: VerifyFlags,
) -> Result<(), ScriptError> {
    verify_input(transaction, output, 1, flags)
}

/// The half of `test_witness` with one key (`core:src/test/transaction_tests.cpp:572-700`): P2PK, P2SH(P2PK), P2WPKH and
/// P2SH(P2WPKH), each spent by its own key and by that of another.
#[test]
fn test_witness_of_one_key() {
    let mut rng = Rng::new(3);
    for compressed in [true, false] {
        let key1 = random_key(&mut rng, compressed);
        let key2 = random_key(&mut rng, compressed);
        let public = key1.pub_key();
        for form in FORMS {
            let in_witness = matches!(form, Form::Witness | Form::P2shWitness);
            let script = if in_witness {
                p2pkh(&public)
            } else {
                Script::new().data(public.as_bytes()).op(OP_CHECKSIG)
            };
            let spent_by = |key: &Key| {
                let mut stack = vec![form.sign(key, &script)];
                if in_witness {
                    stack.push(key.pub_key().as_bytes().to_vec());
                }
                form.spend(&script, &p2wpkh(&public), &stack)
            };
            let (output, good) = spent_by(&key1);
            let (same_output, bad) = spent_by(&key2);
            assert!(output == same_output);
            for flags in FLAGS {
                // Core does not sign for these; the interpreter refuses them by policy only.
                let expected = if in_witness && !compressed && flags == VerifyFlags::STANDARD {
                    Err(ScriptError::WitnessPubKeyType)
                } else {
                    Ok(())
                };
                assert_eq!(verify(&output, &good, flags), expected);
                assert_eq!(
                    verify(&output, &bad, flags).is_ok(),
                    !form.is_checked(flags)
                );
            }
            // The other key's signature and this key.
            if in_witness {
                let mut bad = good.clone();
                bad.inputs[0].witness[0] = form.sign(&key2, &script);
                assert_eq!(verify(&output, &bad, FLAGS[2]), Err(ScriptError::EvalFalse));
                // The amount is signed.
                let other_amount = verify_input(&good, &output, 2, FLAGS[2]);
                assert_eq!(other_amount, Err(ScriptError::EvalFalse));
            }
        }
    }
}

/// The half of `test_witness` with a 2 of 2 multisig (`core:src/test/transaction_tests.cpp:702-748`): what Core's signing
/// code makes of it with one key, and with both. Combining the two is signing code and not here.
#[test]
fn test_witness_of_two_keys() {
    let mut rng = Rng::new(4);
    let key1 = random_key(&mut rng, true);
    let key2 = random_key(&mut rng, true);
    let script = multisig(2, &[key1.pub_key(), key2.pub_key()]);
    for form in FORMS {
        let sign = |key| form.sign(key, &script);
        for (stack, complete) in [
            (vec![vec![], sign(&key1), sign(&key2)], true),
            (vec![vec![], sign(&key1)], false),
            (vec![vec![], sign(&key2)], false),
            (vec![vec![], sign(&key1), vec![]], false),
            (vec![vec![], vec![], sign(&key2)], false),
            (vec![vec![], sign(&key2), sign(&key1)], false),
        ] {
            let mut stack: Stack = stack;
            if matches!(form, Form::Witness | Form::P2shWitness) {
                stack.push(script.as_bytes().to_vec());
            }
            let (output, transaction) = form.spend(&script, &p2wsh(&script), &stack);
            for flags in FLAGS {
                assert_eq!(
                    verify(&output, &transaction, flags).is_ok(),
                    complete || !form.is_checked(flags)
                );
            }
        }
    }
}

/// `tx_no_inputs`, `tx_oversized` and the end of `basic_transaction_tests` (`core:src/test/transaction_tests.cpp:343-392`), for
/// the copy of `CheckTransaction` above.
#[test]
fn the_check_of_transactions() {
    let none = Transaction::default();
    assert_eq!(check_transaction(&none), Err("bad-txns-vin-empty"));

    let of_size = |payload: usize| {
        let mut transaction = spend();
        transaction.outputs[0].script_pub_key = Script::new().data(&vec![0; payload]);
        transaction
    };
    let most = 1_000_000;
    let around = of_size(most).to_bytes_without_witness().len() - most;
    let reason = check_transaction(&of_size(most - around));
    assert_eq!(reason, Err("bad-cb-length"));
    let reason = check_transaction(&of_size(most - around + 1));
    assert_eq!(reason, Err("bad-txns-oversize"));

    let mut twice = spend();
    twice.inputs.push(twice.inputs[0].clone());
    assert_eq!(check_transaction(&twice), Err("bad-txns-inputs-duplicate"));
}
