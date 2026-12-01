//! Finding the keys to sign with: `SignTransaction`, `SignMessage` and `FillPSBT` of the descriptor manager
//! (`core:src/wallet/scriptpubkeyman.cpp:1271-1334`, `:1346-1471`).

use std::collections::BTreeMap;
use std::fmt;

use rbw_descriptor::signing_provider::SigningProvider;
use rbw_descriptor::{FlatSigningProvider, HidingSigningProvider};
use rbw_keys::sighash::PrecomputedTransactionData;
use rbw_keys::signmessage::message_sign;
use rbw_keys::solver::{TxoutType, solve};
use rbw_keys::{
    Destination, KeyId, OutPoint, PubKey, Script, Transaction, TxOut, script_for_destination,
};
use rbw_psbt::{PartiallySignedTransaction, PsbtError, PsbtInput};

use crate::descriptor_spkm::DescriptorScriptPubKeyMan;
use crate::storage::WalletStorage;

/// `SigningResult` (`core:src/common/signmessage.h:44-48`) without `OK`. `Display` is `SigningResultString`
/// (`core:src/common/signmessage.cpp:81-92`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningError {
    /// `PRIVATE_KEY_NOT_AVAILABLE`.
    PrivateKeyNotAvailable,
    /// `SIGNING_FAILED`.
    SigningFailed,
}

impl fmt::Display for SigningError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::PrivateKeyNotAvailable => "Private key not available",
            Self::SigningFailed => "Sign failed",
        })
    }
}

impl std::error::Error for SigningError {}

/// `PSBTFillOptions` (`core:src/common/types.h:31-51`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PsbtFillOptions {
    /// Whether to sign.
    pub sign: bool,
    /// The sighash type to sign with, when the PSBT has none.
    pub sighash_type: Option<i32>,
    /// Whether to make the final script and witness where that can be done.
    pub finalize: bool,
    /// Whether to put in key paths.
    pub bip32_derivs: bool,
}

impl Default for PsbtFillOptions {
    fn default() -> Self {
        Self {
            sign: true,
            sighash_type: None,
            finalize: true,
            bip32_derivs: true,
        }
    }
}

/// `SignTransaction` of the manager (`core:src/wallet/scriptpubkeyman.cpp:1346-1358`): with the keys of all the coins together.
pub(crate) fn sign_transaction(
    manager: &DescriptorScriptPubKeyMan,
    storage: &dyn WalletStorage,
    transaction: &mut Transaction,
    coins: &BTreeMap<OutPoint, TxOut>,
    sighash_type: i32,
    errors: &mut BTreeMap<usize, String>,
) -> bool {
    let mut keys = FlatSigningProvider::default();
    for coin in coins.values() {
        if let Some(coin_keys) = manager.provider_for_script(&coin.script_pub_key, Some(storage)) {
            keys.merge(coin_keys);
        }
    }
    gap::sign_transaction(transaction, &keys, coins, sighash_type, errors)
}

/// `SignMessage` of the manager (`core:src/wallet/scriptpubkeyman.cpp:1360-1376`).
pub(crate) fn sign_message(
    manager: &DescriptorScriptPubKeyMan,
    storage: &dyn WalletStorage,
    message: &[u8],
    pub_key_hash: &[u8; 20],
) -> Result<String, SigningError> {
    let script = script_for_destination(&Destination::PubKeyHash(*pub_key_hash));
    let key = manager
        .provider_for_script(&script, Some(storage))
        .and_then(|keys| keys.get_key(&KeyId(*pub_key_hash)))
        .ok_or(SigningError::PrivateKeyNotAvailable)?;
    message_sign(&key, message).map_err(|_| SigningError::SigningFailed)
}

/// `FillPSBT` of the manager (`core:src/wallet/scriptpubkeyman.cpp:1378-1471`). The answer is the number of inputs that are signed
/// now, or with `sign` off could be.
pub(crate) fn fill_psbt(
    manager: &DescriptorScriptPubKeyMan,
    storage: &dyn WalletStorage,
    psbt: &mut PartiallySignedTransaction,
    data: &PrecomputedTransactionData,
    options: &PsbtFillOptions,
) -> Result<usize, PsbtError> {
    let mut signed = 0_usize;
    for index in 0..psbt.inputs.len() {
        let Some(input) = psbt.inputs.get(index) else {
            break;
        };
        if input.is_signed() {
            continue;
        }
        let Some(script) = spent_script(input)? else {
            // "There's no UTXO so we can just skip this now."
            continue;
        };
        let private = options.sign.then_some(storage);
        let keys = match manager.provider_for_script(&script, private) {
            Some(keys) => keys,
            None => keys_for_input(manager, storage, input, &script),
        };
        let hiding = HidingSigningProvider::new(
            &keys,
            /* hide_secret */ !options.sign,
            /* hide_origin */ !options.bip32_derivs,
        );
        match gap::sign_psbt_input(&hiding, psbt, index, data, options) {
            Ok(()) | Err(PsbtError::Incomplete) => {}
            Err(error) => return Err(error),
        }
        let signed_one = psbt.inputs.get(index).is_some_and(PsbtInput::is_signed);
        if signed_one || !options.sign {
            signed = signed.saturating_add(1);
        }
    }

    // "Fill in the bip32 keypaths and redeemscripts for the outputs so that hardware wallets can identify change."
    for index in 0..psbt.outputs.len() {
        let Some(output) = psbt.outputs.get(index) else {
            break;
        };
        if let Some(keys) = manager.provider_for_script(&output.script, None) {
            let hiding = HidingSigningProvider::new(
                &keys,
                /* hide_secret */ true,
                /* hide_origin */ !options.bip32_derivs,
            );
            gap::update_psbt_output(&hiding, psbt, index);
        }
    }
    Ok(signed)
}

/// The script an input spends, if it is known.
fn spent_script(input: &PsbtInput) -> Result<Option<Script>, PsbtError> {
    if !input.witness_utxo.is_null() {
        return Ok(Some(input.witness_utxo.script_pub_key.clone()));
    }
    let Some(transaction) = &input.non_witness_utxo else {
        return Ok(None);
    };
    usize::try_from(input.prev_out)
        .ok()
        .and_then(|output| transaction.outputs.get(output))
        .map(|output| Some(output.script_pub_key.clone()))
        .ok_or(PsbtError::MissingInputs)
}

/// "Maybe there are pubkeys listed that we can sign for" (`core:src/wallet/scriptpubkeyman.cpp:1409-1445`). With private keys, also when
/// the caller does not sign: the provider that is made of them hides them.
fn keys_for_input(
    manager: &DescriptorScriptPubKeyMan,
    storage: &dyn WalletStorage,
    input: &PsbtInput,
    script: &Script,
) -> FlatSigningProvider {
    let mut pub_keys: Vec<PubKey> = input.hd_keypaths.keys().cloned().collect();
    let (kind, solutions) = solve(script);
    if kind == TxoutType::WitnessV1Taproot
        && let Some(output_key) = solutions.first()
    {
        for header in [2, 3] {
            let mut bytes = vec![header];
            bytes.extend_from_slice(output_key);
            pub_keys.push(PubKey::from_slice(&bytes));
        }
    }
    for key in input.tap_bip32_paths.keys() {
        pub_keys.extend(key.pub_keys());
    }
    let mut keys = FlatSigningProvider::default();
    for pub_key in &pub_keys {
        if let Some(more) = manager.get_signing_provider_for_pub_key(storage, pub_key) {
            keys.merge(more);
        }
    }
    keys
}

/// **Not built: the three calls into `rbw-sign`**, the port of `core:src/script/sign.cpp` and of the signing part of
/// `core:src/psbt.cpp`. Each function here is one call there, with the same arguments. Until then nothing is signed and
/// nothing is put into a PSBT, and every caller is told so.
mod gap {
    use super::{
        BTreeMap, FlatSigningProvider, HidingSigningProvider, OutPoint, PartiallySignedTransaction,
        PrecomputedTransactionData, PsbtError, PsbtFillOptions, Transaction, TxOut,
    };

    /// The text of an input that is not signed. Ours.
    const NOT_BUILT: &str = "Signing is not built yet";

    /// `SignTransaction` (`core:src/script/sign.cpp:1025-1091`).
    pub(super) fn sign_transaction(
        transaction: &mut Transaction,
        _keys: &FlatSigningProvider,
        _coins: &BTreeMap<OutPoint, TxOut>,
        _sighash_type: i32,
        errors: &mut BTreeMap<usize, String>,
    ) -> bool {
        for index in 0..transaction.inputs.len() {
            errors.insert(index, NOT_BUILT.to_owned());
        }
        false
    }

    /// `SignPSBTInput` (`core:src/psbt.cpp:643-758`).
    pub(super) fn sign_psbt_input(
        _keys: &HidingSigningProvider<'_>,
        _psbt: &mut PartiallySignedTransaction,
        _index: usize,
        _data: &PrecomputedTransactionData,
        _options: &PsbtFillOptions,
    ) -> Result<(), PsbtError> {
        Err(PsbtError::Unsupported)
    }

    /// `UpdatePSBTOutput` (`core:src/psbt.cpp:597-620`).
    pub(super) fn update_psbt_output(
        _keys: &HidingSigningProvider<'_>,
        _psbt: &mut PartiallySignedTransaction,
        _index: usize,
    ) {
    }
}
