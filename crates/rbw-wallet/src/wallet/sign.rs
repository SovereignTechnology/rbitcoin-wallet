//! `SignTransaction` and `FillPSBT` of the wallet (`core:src/wallet/wallet.cpp:2194-2281`): every manager in turn.

use std::collections::BTreeMap;
use std::sync::Arc;

use rbw_keys::{OutPoint, Transaction, TxOut};
use rbw_psbt::{
    PartiallySignedTransaction, PsbtError, precompute_psbt_data, remove_unnecessary_transactions,
};
use rbw_rpc_util::SignerError;
use rbw_sign::{InputError, psbt_input_signed_and_verified};
use rbw_spkm::{PsbtFillOptions, ScriptPubKeyMan};

use super::{State, Storage, signer};

/// What `FillPSBT` answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Filled {
    /// `complete`: every input is signed, and the signatures are right.
    pub complete: bool,
    /// `n_signed`: how many inputs the managers signed now, or could have.
    pub signed: usize,
}

/// Why `FillPSBT` did not fill.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FillError {
    /// What it answers.
    Psbt(PsbtError),
    /// What it throws: an exception of the external signer's.
    Signer(SignerError),
}

impl From<PsbtError> for FillError {
    fn from(error: PsbtError) -> Self {
        Self::Psbt(error)
    }
}

impl From<SignerError> for FillError {
    fn from(error: SignerError) -> Self {
        Self::Signer(error)
    }
}

impl State {
    /// `SignTransaction(CMutableTransaction&)` (`core:src/wallet/wallet.cpp:2194-2211`), of a transaction that spends what the wallet knows.
    pub fn sign_own_transaction(&self, st: &Storage, transaction: &mut Transaction) -> bool {
        let mut coins = BTreeMap::new();
        for input in &transaction.inputs {
            let output = self.txs.get(&input.prevout.txid).and_then(|tx| {
                let index = usize::try_from(input.prevout.index).ok()?;
                tx.tx().outputs.get(index)
            });
            let Some(output) = output else {
                return false;
            };
            coins.insert(input.prevout, output.clone());
        }
        // `SIGHASH_DEFAULT`.
        self.sign_transaction(st, transaction, &coins, 0, &mut BTreeMap::new())
    }

    /// `SignTransaction` with the coins (`core:src/wallet/wallet.cpp:2213-2226`). `errors` is by the index of the input.
    pub fn sign_transaction(
        &self,
        st: &Storage,
        transaction: &mut Transaction,
        coins: &BTreeMap<OutPoint, TxOut>,
        sighash_type: i32,
        errors: &mut BTreeMap<usize, InputError>,
    ) -> bool {
        self.all_script_pub_key_mans()
            .iter()
            .any(|manager| manager.sign_transaction(st, transaction, coins, sighash_type, errors))
    }

    /// `FillPSBT` (`core:src/wallet/wallet.cpp:2228-2281`).
    pub fn fill_psbt(
        &self,
        st: &Storage,
        psbt: &mut PartiallySignedTransaction,
        options: &PsbtFillOptions,
    ) -> Result<Filled, FillError> {
        for input in &mut psbt.inputs {
            // "If we have no utxo, grab it from the wallet." What signs takes the smaller one if that is enough.
            if !input.is_signed()
                && input.non_witness_utxo.is_none()
                && let Some(tx) = self.txs.get(&input.prev_txid)
            {
                input.non_witness_utxo = Some(Arc::new(tx.tx().clone()));
            }
        }
        let data = precompute_psbt_data(psbt).ok_or(PsbtError::InvalidTx)?;
        let mut signed = 0_usize;
        for manager in self.all_script_pub_key_mans() {
            if options.sign && self.is_of_signer(&manager) {
                signer::sign(st, psbt, options.finalize)?;
                continue;
            }
            signed = signed.saturating_add(manager.fill_psbt(st, psbt, &data, options)?);
        }
        remove_unnecessary_transactions(psbt);
        let complete = (0..psbt.inputs.len())
            .all(|index| psbt_input_signed_and_verified(psbt, index, Some(&data)));
        Ok(Filled { complete, signed })
    }
}
