//! `ExternalSignerScriptPubKeyMan` (`core:src/wallet/external_signer_scriptpubkeyman.cpp`) and what `CWallet` does with it. Its managers are
//! the ones [`State`] has the identifiers of; they are of the type of all the others.
//!
//! The wallet's lock is held while a signer works, as Core's is: what else needs the wallet waits.

use std::sync::Arc;

use rbw_descriptor::{Descriptor, FlatSigningProvider, infer_descriptor, parse};
use rbw_json::Value;
use rbw_keys::{Destination, script_for_destination};
use rbw_psbt::{PartiallySignedTransaction, PsbtError};
use rbw_rpc_util::{ExternalSigner, SignerError};
use rbw_sign::finalize_psbt;
use rbw_spkm::{DescriptorScriptPubKeyMan, ScriptPubKeyMan};
use rbw_walletdb::wallet_batch::WalletBatch;

use super::sign::FillError;
use super::{Manager, State, Storage};
use crate::error::WalletError;

/// `GetExternalSigner` (`core:src/wallet/external_signer_scriptpubkeyman.cpp:54-63`). The inner error is Core's text.
fn external_signer(st: &Storage) -> Result<Result<ExternalSigner<'_>, &'static str>, SignerError> {
    let Some(link) = st.host.signer() else {
        return Ok(Err("restart bitcoind with -signer=<cmd>"));
    };
    let mut signers = ExternalSigner::enumerate(link)?.into_iter();
    Ok(match (signers.next(), signers.next()) {
        (None, _) => Err("No external signers found"),
        (Some(signer), None) => Ok(signer),
        (Some(_), Some(_)) => {
            Err("More than one external signer found. Please connect only one at a time.")
        }
    })
}

/// Where Core throws the text.
fn need_signer(st: &Storage) -> Result<ExternalSigner<'_>, WalletError> {
    external_signer(st)?.map_err(|text| WalletError::Exception(text.to_owned()))
}

/// `FillPSBT` of one of its managers, to sign (`core:src/wallet/external_signer_scriptpubkeyman.cpp:88-114`).
pub(super) fn sign(
    st: &Storage,
    psbt: &mut PartiallySignedTransaction,
    finalize: bool,
) -> Result<(), FillError> {
    if psbt.inputs.iter().all(|input| input.is_signed()) {
        return Ok(());
    }
    let signer = match external_signer(st)? {
        Ok(signer) => signer,
        Err(text) => {
            st.log.warning(text);
            return Err(PsbtError::ExternalSignerNotFound.into());
        }
    };
    match signer.sign_transaction(psbt, st.host.signer_any_transaction())? {
        Ok(signed) => *psbt = signed,
        Err(failure) => {
            st.log.warning(format!("Failed to sign: {failure}"));
            return Err(PsbtError::ExternalSignerFailed.into());
        }
    }
    if finalize {
        let _ = finalize_psbt(psbt);
    }
    Ok(())
}

fn unexpected() -> WalletError {
    WalletError::Exception("SetupDescriptorScriptPubKeyMans: Unexpected result".to_owned())
}

impl State {
    /// Whether a manager is one of a signer (`dynamic_cast<ExternalSignerScriptPubKeyMan*>`): those made for one, and in a wallet with
    /// the flag every one that was in the file (`core:src/wallet/wallet.cpp:3625-3634`).
    pub(super) fn is_of_signer(&self, manager: &Manager) -> bool {
        self.of_signer.contains(&manager.get_id())
    }

    /// The managers that are here now are of a signer.
    pub(super) fn mark_all_of_signer(&mut self) {
        self.of_signer = self.managers.keys().copied().collect();
    }

    /// `SetupDescriptorScriptPubKeyMans` of a wallet that has a signer (`core:src/wallet/wallet.cpp:3687-3723`). Core reports a failure as
    /// an exception.
    pub(super) fn setup_signer_script_pub_key_mans(
        &mut self,
        st: &Storage,
    ) -> Result<(), WalletError> {
        // Core has a TODO for the account.
        let result = need_signer(st)?.get_descriptors(0)?;
        if !result.is_object() {
            return Err(unexpected());
        }
        let failed = |text: &str| Err(WalletError::Exception(text.to_owned()));
        let mut batch = st.batch()?;
        if batch.txn_begin().is_err() {
            return failed("Error: cannot create db transaction for descriptors import");
        }
        if let Err(error) = self.take_descriptors(st, &mut batch, &result) {
            let _ = batch.txn_abort();
            return Err(error);
        }
        if batch.txn_commit().is_err() {
            return failed("Error: cannot commit db transaction for descriptors import");
        }
        Ok(())
    }

    /// The two lists of descriptors a signer gave.
    fn take_descriptors(
        &mut self,
        st: &Storage,
        batch: &mut WalletBatch<'_>,
        result: &Value,
    ) -> Result<(), WalletError> {
        for internal in [false, true] {
            let descriptors = result.find_value(if internal { "internal" } else { "receive" });
            if !descriptors.is_array() {
                return Err(unexpected());
            }
            for value in descriptors.values() {
                let descriptor = first_descriptor(st, value.val_bytes())?;
                let Some(output_type) = descriptor.output_type() else {
                    continue;
                };
                let manager = DescriptorScriptPubKeyMan::create_for_external_signer(
                    st,
                    batch,
                    st.args.keypool_size,
                    Arc::new(descriptor),
                    u64::try_from(st.host.time()).unwrap_or_default(),
                )?;
                let id = self.add_script_pub_key_man(st, manager).get_id();
                self.of_signer.insert(id);
                self.add_active_script_pub_key_man_with_db(st, batch, id, output_type, internal)?;
            }
        }
        Ok(())
    }

    /// `DisplayAddress` (`core:src/wallet/wallet.cpp:2756-2768`). The inner error is Core's text.
    pub fn display_address(
        &self,
        st: &Storage,
        destination: &Destination,
    ) -> Result<Result<(), Vec<u8>>, WalletError> {
        let script = script_for_destination(destination);
        let Some(manager) = self
            .script_pub_key_mans(st, &script)
            .into_iter()
            .find(|manager| self.is_of_signer(manager))
        else {
            return Ok(Err(
                b"There is no ScriptPubKeyManager for this address".to_vec()
            ));
        };
        let signer = need_signer(st)?;
        // `core:src/wallet/external_signer_scriptpubkeyman.cpp:65-85`. Core does not look whether there is a provider.
        let provider = manager
            .get_solving_provider(&script)
            .ok_or(WalletError::Internal("A script that is the manager's"))?;
        let descriptor = infer_descriptor(&script, &provider, st.params).to_string();
        let result = signer.display_address(descriptor.expose())?;
        let error = result.find_value("error");
        if error.is_str() {
            let text = SignerError::exception(&[b"Signer returned error: ", error.val_bytes()]);
            return Ok(Err(text.what()));
        }
        let address = result.find_value("address");
        if !address.is_str() {
            return Ok(Err(b"Signer did not echo address".to_vec()));
        }
        if address.val_bytes() != st.encode(destination).as_bytes() {
            let text = SignerError::exception(&[
                b"Signer echoed unexpected address ",
                address.val_bytes(),
            ]);
            return Ok(Err(text.what()));
        }
        Ok(Ok(()))
    }
}

/// The descriptor of a text, or the first of those it is of.
fn first_descriptor(st: &Storage, text: &[u8]) -> Result<Descriptor, WalletError> {
    let refused = |why: &str| {
        WalletError::from(SignerError::exception(&[
            b"SetupDescriptorScriptPubKeyMans: Invalid descriptor \"",
            text,
            b"\" (",
            why.as_bytes(),
            b")",
        ]))
    };
    // Private keys in it are kept nowhere.
    let mut keys = FlatSigningProvider::new();
    let text = std::str::from_utf8(text).map_err(|_| refused(""))?;
    parse(text, st.params, &mut keys, false)
        .map_err(|error| refused(error.message()))?
        .into_iter()
        .next()
        .ok_or_else(|| refused(""))
}
