//! What the tests share.

use std::cell::Cell;
use std::sync::Arc;

use rbw_descriptor::{
    Descriptor, FillableSigningProvider, FlatSigningProvider, HidingSigningProvider, parse,
};
use rbw_keys::params::REGTEST;
use rbw_keys::sighash::PrecomputedTransactionData;
use rbw_keys::signature_data::SignatureData;
use rbw_keys::solver::{TxoutType, solve};
use rbw_keys::{
    AddressParams, Key, OutPoint, PubKey, Script, Transaction, TxIn, TxOut, Txid, XOnlyPubKey,
};
use rbw_psbt::{
    PartiallySignedTransaction, PsbtError, precompute_psbt_data, remove_unnecessary_transactions,
};
use rbw_script::{ScriptError, TransactionSignatureChecker, VerifyFlags, verify_script};
use rbw_sign::{
    Coins, PsbtFillOptions, SignOptions, psbt_input_signed_and_verified, sign_psbt_input,
    sign_signature, update_psbt_output,
};

use crate::rng::Rng;
use crate::support::random_key;

/// Some compressed keys, the same ones on each run.
pub fn keys<const N: usize>(seed: u64) -> [Key; N] {
    let mut rng = Rng::new(seed);
    std::array::from_fn(|_| random_key(&mut rng, true))
}

/// A keystore with these keys.
pub fn keystore(keys: &[Key]) -> FillableSigningProvider {
    let mut keystore = FillableSigningProvider::new();
    for key in keys {
        keystore.add_key(key);
    }
    keystore
}

/// A transaction with one output of each script, all of this value. It has an input, as a PSBT that holds it cannot be read
/// otherwise.
pub fn funding(scripts: &[Script], value: i64) -> Transaction {
    Transaction {
        inputs: vec![TxIn::default()],
        outputs: scripts
            .iter()
            .map(|script| TxOut {
                value,
                script_pub_key: script.clone(),
            })
            .collect(),
        ..Transaction::default()
    }
}

/// A transaction that spends these outputs of another one, to one output of 1 satoshi.
pub fn spending(funding: &Transaction, indexes: &[u32]) -> Transaction {
    let txid = funding.txid();
    Transaction {
        inputs: indexes
            .iter()
            .map(|&index| TxIn {
                prevout: OutPoint { txid, index },
                ..TxIn::default()
            })
            .collect(),
        outputs: vec![TxOut {
            value: 1,
            script_pub_key: Script::new(),
        }],
        ..Transaction::default()
    }
}

/// What the inputs of a transaction spend, when it is all of one other.
pub fn coins(funding: &Transaction) -> Coins {
    let txid: Txid = funding.txid();
    (0..)
        .zip(&funding.outputs)
        .map(|(index, output)| (OutPoint { txid, index }, output.clone()))
        .collect()
}

/// `SignSignature` for an output of a transaction.
pub fn sign_output(
    keystore: &FillableSigningProvider,
    funding: &Transaction,
    transaction: &mut Transaction,
    hash_type: u8,
) -> bool {
    let index = transaction.inputs[0].prevout.index;
    let output = &funding.outputs[usize::try_from(index).unwrap()];
    sign_signature(
        keystore,
        &output.script_pub_key,
        transaction,
        0,
        output.value,
        SignOptions::new(i32::from(hash_type)),
        &mut SignatureData::default(),
    )
}

/// Verifies each input of a transaction with what it spends.
pub fn verify(transaction: &Transaction, coins: &Coins) -> Vec<Result<(), ScriptError>> {
    let spent: Vec<TxOut> = transaction
        .inputs
        .iter()
        .map(|input| coins[&input.prevout].clone())
        .collect();
    let data = PrecomputedTransactionData::new(transaction, spent.clone(), false).unwrap();
    (0..)
        .zip(&transaction.inputs)
        .zip(&spent)
        .map(|((index, input), output)| {
            verify_script(
                &input.script_sig,
                &output.script_pub_key,
                &input.witness,
                VerifyFlags::STANDARD,
                &TransactionSignatureChecker::new(transaction, index, output.value, Some(&data)),
            )
        })
        .collect()
}

/// A descriptor of regtest, and the private keys in it.
pub fn descriptor(text: &str) -> (Descriptor, FlatSigningProvider) {
    let mut keys = FlatSigningProvider::new();
    let mut descriptors = parse(text, &REGTEST, &mut keys, false).unwrap();
    assert_eq!(descriptors.len(), 1, "{text}");
    (descriptors.remove(0), keys)
}

/// The only script of a descriptor at a position, and all that is known of it, its private keys among that.
pub fn expand(
    descriptor: &Descriptor,
    keys: &FlatSigningProvider,
    position: u32,
) -> (Script, FlatSigningProvider) {
    let mut provider = FlatSigningProvider::new();
    let mut scripts = descriptor
        .expand(position, keys, &mut provider, None)
        .unwrap();
    descriptor.expand_private(position, keys, &mut provider);
    assert_eq!(scripts.len(), 1);
    (scripts.remove(0), provider)
}

/// A counter in place of random bytes. Every call gives other ones.
pub struct Counter {
    start: u64,
    calls: Cell<u64>,
}

impl Counter {
    /// Two counters give the same bytes when they start so close that they meet.
    pub fn starting_at(start: u64) -> Self {
        Self {
            start,
            calls: Cell::new(0),
        }
    }

    pub fn fill(&self, bytes: &mut [u8; 32]) -> bool {
        *bytes = Rng::new(self.start + self.calls.get()).array();
        self.calls.set(self.calls.get() + 1);
        true
    }

    pub fn calls(&self) -> u64 {
        self.calls.get()
    }
}

/// A descriptor at one position: its scripts, what is known of them, and that with the private keys.
struct Position {
    scripts: Vec<Script>,
    solving: FlatSigningProvider,
    signing: FlatSigningProvider,
}

/// Descriptors with their private keys, in the place of Core's wallet. Each descriptor is a `DescriptorScriptPubKeyMan`.
#[derive(Default)]
pub struct MiniWallet {
    descriptors: Vec<Vec<Position>>,
    transactions: Vec<Arc<Transaction>>,
}

impl MiniWallet {
    /// Adds a descriptor, its scripts at these positions.
    pub fn import(
        &mut self,
        text: &str,
        params: &'static AddressParams,
        positions: std::ops::Range<u32>,
    ) {
        let mut keys = FlatSigningProvider::new();
        let descriptors = parse(text, params, &mut keys, false).unwrap();
        for descriptor in descriptors {
            let expanded = positions.clone().map(|position| {
                let mut solving = FlatSigningProvider::new();
                let scripts = descriptor
                    .expand(position, &keys, &mut solving, None)
                    .unwrap();
                let mut signing = solving.clone();
                descriptor.expand_private(position, &keys, &mut signing);
                Position {
                    scripts,
                    solving,
                    signing,
                }
            });
            self.descriptors.push(expanded.collect());
        }
    }

    /// Adds a transaction to `mapWallet`.
    pub fn add_transaction(&mut self, transaction: Transaction) {
        self.transactions.push(Arc::new(transaction));
    }

    /// `CWallet::FillPSBT` (`core:src/wallet/wallet.cpp:2228-2278`): whether every input is signed by the end.
    pub fn fill(
        &self,
        psbt: &mut PartiallySignedTransaction,
        options: &PsbtFillOptions<'_>,
    ) -> Result<bool, PsbtError> {
        for input in &mut psbt.inputs {
            if !input.is_signed() && input.non_witness_utxo.is_none() {
                input.non_witness_utxo = self
                    .transactions
                    .iter()
                    .find(|transaction| transaction.txid() == input.prev_txid)
                    .cloned();
            }
        }
        let data = precompute_psbt_data(psbt).ok_or(PsbtError::InvalidTx)?;
        for descriptor in &self.descriptors {
            fill_from(descriptor, psbt, &data, options)?;
        }
        remove_unnecessary_transactions(psbt);
        Ok((0..psbt.inputs.len())
            .all(|index| psbt_input_signed_and_verified(psbt, index, Some(&data))))
    }
}

/// `DescriptorScriptPubKeyMan::FillPSBT` (`core:src/wallet/scriptpubkeyman.cpp:1378-1471`).
fn fill_from(
    positions: &[Position],
    psbt: &mut PartiallySignedTransaction,
    data: &PrecomputedTransactionData,
    options: &PsbtFillOptions<'_>,
) -> Result<(), PsbtError> {
    let find = |script: &Script| {
        positions
            .iter()
            .find(|position| position.scripts.contains(script))
    };
    for index in 0..psbt.inputs.len() {
        let input = &psbt.inputs[index];
        if input.is_signed() {
            continue;
        }
        let script = if !input.witness_utxo.is_null() {
            input.witness_utxo.script_pub_key.clone()
        } else if let Some(previous) = &input.non_witness_utxo {
            let output = usize::try_from(input.prev_out).unwrap();
            let output = previous.outputs.get(output);
            output
                .ok_or(PsbtError::MissingInputs)?
                .script_pub_key
                .clone()
        } else {
            continue;
        };
        let mut keys = FlatSigningProvider::new();
        if let Some(position) = find(&script) {
            let known = if options.sign {
                &position.signing
            } else {
                &position.solving
            };
            keys.merge(known.clone());
        } else {
            let mut pub_keys: Vec<PubKey> = input.hd_keypaths.keys().copied().collect();
            let (kind, solutions) = solve(&script);
            let output = solutions
                .first()
                .filter(|_| kind == TxoutType::WitnessV1Taproot);
            let x_only = output
                .map(|key| XOnlyPubKey(key.as_slice().try_into().unwrap()))
                .into_iter()
                .chain(input.tap_bip32_paths.keys().copied());
            pub_keys.extend(x_only.flat_map(|key| key.pub_keys()));
            for key in pub_keys {
                let known = positions
                    .iter()
                    .find(|position| position.solving.pub_keys.contains_key(&key.id()));
                if let Some(position) = known {
                    keys.merge(position.signing.clone());
                }
            }
        }
        let provider = HidingSigningProvider::new(&keys, !options.sign, !options.bip32_derivs);
        let signed = sign_psbt_input(&provider, psbt, index, Some(data), options, None);
        match signed {
            Ok(()) | Err(PsbtError::Incomplete) => {}
            Err(error) => return Err(error),
        }
    }
    for index in 0..psbt.outputs.len() {
        if let Some(position) = find(&psbt.outputs[index].script) {
            let provider =
                HidingSigningProvider::new(&position.solving, true, !options.bip32_derivs);
            update_psbt_output(&provider, psbt, index);
        }
    }
    Ok(())
}
