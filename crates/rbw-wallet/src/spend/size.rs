//! How large an input and a transaction are once they are signed (`core:src/wallet/spend.cpp:48-192`).

use rbw_descriptor::{
    Descriptor, FlatSigningProvider, MultiSigningProvider, OutputType, SigningProvider,
    infer_descriptor,
};
use rbw_keys::{OutPoint, Transaction, TxIn, TxOut};
use rbw_spkm::ScriptPubKeyMan;
use rbw_walletdb::flags::WalletFlags;

use crate::coincontrol::CoinControl;
use crate::error::WalletError;
use crate::policy::{count, int, output_size, size_of_compact_size, virtual_size};
use crate::wallet::{State, Storage};

const SCALE: i64 = rbw_coinselect::WITNESS_SCALE_FACTOR;

/// `TxSize` (`core:src/wallet/spend.h:27-30`). Core has -1 for what is not known; here that is `None` in its place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxSize {
    /// Virtual bytes.
    pub virtual_size: i64,
    /// Weight.
    pub weight: i64,
}

/// `CanGrindR` (`core:src/wallet/wallet.cpp:4178-4181`).
pub(super) fn can_grind_r(st: &Storage) -> bool {
    !st.is_flag_set(WalletFlags::DISABLE_PRIVATE_KEYS)
}

/// `IsSegwit` (`core:src/wallet/spend.cpp:49-52`).
fn is_segwit(descriptor: &Descriptor) -> bool {
    descriptor
        .output_type()
        .is_some_and(|kind| kind != OutputType::Legacy)
}

/// `UseMaxSig` (`core:src/wallet/spend.cpp:55-59`).
fn use_max_sig(outpoint: &OutPoint, coin_control: Option<&CoinControl>) -> bool {
    coin_control.is_some_and(|control| control.is_external_selected(outpoint))
}

/// `MaxInputWeight` (`core:src/wallet/spend.cpp:69-90`).
fn max_input_weight(
    descriptor: &Descriptor,
    outpoint: &OutPoint,
    coin_control: Option<&CoinControl>,
    tx_is_segwit: bool,
    can_grind_r: bool,
) -> Option<i64> {
    let max_sig = !can_grind_r || use_max_sig(outpoint, coin_control);
    let satisfaction = descriptor.max_satisfaction_weight(max_sig)?;
    let elements = descriptor.max_satisfaction_elems()?;
    let positive = |size: i64| u64::try_from(size).unwrap_or_default();
    let (script_sig_len, witness_len) = if is_segwit(descriptor) {
        (1, size_of_compact_size(positive(elements)))
    } else {
        let len = satisfaction.div_euclid(SCALE);
        (size_of_compact_size(positive(len)), i64::from(tx_is_segwit))
    };
    Some(
        (32 + 4 + 4 + script_sig_len)
            .saturating_mul(SCALE)
            .saturating_add(witness_len)
            .saturating_add(satisfaction),
    )
}

/// `CalculateMaximumSignedInputSize` with a provider (`core:src/wallet/spend.cpp:92-103`): -1 when it is not known.
pub fn maximum_signed_input_size_with(
    st: &Storage,
    output: &TxOut,
    outpoint: &OutPoint,
    provider: Option<&FlatSigningProvider>,
    coin_control: Option<&CoinControl>,
) -> i32 {
    let Some(provider) = provider else {
        return -1;
    };
    let descriptor = infer_descriptor(&output.script_pub_key, provider, st.params);
    max_input_weight(&descriptor, outpoint, coin_control, true, can_grind_r(st))
        .map_or(-1, |weight| int(virtual_size(weight)))
}

/// `CalculateMaximumSignedInputSize` with the wallet (`core:src/wallet/spend.cpp:105-109`): -1 when it is not known.
pub fn maximum_signed_input_size(
    st: &Storage,
    state: &State,
    output: &TxOut,
    coin_control: Option<&CoinControl>,
) -> i32 {
    let provider = state.solving_provider(st, &output.script_pub_key);
    maximum_signed_input_size_with(
        st,
        output,
        &OutPoint::default(),
        provider.as_ref(),
        coin_control,
    )
}

/// `GetDescriptor` (`core:src/wallet/spend.cpp:112-123`).
fn descriptor_of(
    st: &Storage,
    state: &State,
    coin_control: Option<&CoinControl>,
    output: &TxOut,
) -> Descriptor {
    let script = &output.script_pub_key;
    let mut providers = MultiSigningProvider::new();
    for manager in state.script_pub_key_mans(st, script) {
        if let Some(provider) = manager.get_solving_provider(script) {
            providers.add_provider(Box::new(provider));
        }
    }
    if let Some(control) = coin_control {
        let provider: Box<dyn SigningProvider> = Box::new(control.external_provider.clone());
        providers.add_provider(provider);
    }
    infer_descriptor(script, &providers, st.params)
}

/// `GetSignedTxinWeight` (`core:src/wallet/spend.cpp:126-141`).
fn signed_input_weight(
    st: &Storage,
    coin_control: Option<&CoinControl>,
    input: &TxIn,
    descriptor: &Descriptor,
    tx_is_segwit: bool,
) -> Option<i64> {
    if let Some(weight) = coin_control.and_then(|control| control.input_weight(&input.prevout)) {
        return Some(weight);
    }
    max_input_weight(
        descriptor,
        &input.prevout,
        coin_control,
        tx_is_segwit,
        can_grind_r(st),
    )
}

/// `CalculateMaximumSignedTxSize` with the outputs that are spent, in the order of the inputs
/// (`core:src/wallet/spend.cpp:144-171`). `None` when it is not known.
pub fn maximum_signed_tx_size_with(
    st: &Storage,
    state: &State,
    tx: &Transaction,
    outputs: &[TxOut],
    coin_control: Option<&CoinControl>,
) -> Result<Option<TxSize>, WalletError> {
    // Version, lock time, how many inputs and outputs.
    let mut weight = (4 + 4)
        + size_of_compact_size(count(tx.inputs.len()))
        + size_of_compact_size(count(tx.outputs.len()));
    weight = weight.saturating_mul(SCALE);
    let descriptors: Vec<Descriptor> = outputs
        .iter()
        .map(|output| descriptor_of(st, state, coin_control, output))
        .collect();
    let tx_is_segwit = descriptors.iter().any(is_segwit);
    if tx_is_segwit {
        // Marker and flag.
        weight = weight.saturating_add(2);
    }
    for output in &tx.outputs {
        weight = weight.saturating_add(output_size(output).saturating_mul(SCALE));
    }
    for (input, descriptor) in tx.inputs.iter().zip(&descriptors) {
        let Some(own) = signed_input_weight(st, coin_control, input, descriptor, tx_is_segwit)
        else {
            return Ok(None);
        };
        if own < 0 {
            return Err(WalletError::internal("An input has a negative weight"));
        }
        weight = weight.saturating_add(own);
    }
    Ok(Some(TxSize {
        virtual_size: virtual_size(weight),
        weight,
    }))
}

/// `CalculateMaximumSignedTxSize` (`core:src/wallet/spend.cpp:173-192`). `None` when it is not known.
pub fn maximum_signed_tx_size(
    st: &Storage,
    state: &State,
    tx: &Transaction,
    coin_control: Option<&CoinControl>,
) -> Result<Option<TxSize>, WalletError> {
    let mut outputs = Vec::with_capacity(tx.inputs.len());
    for input in &tx.inputs {
        if let Some(parent) = state.wallet_tx(&input.prevout.txid) {
            let output = usize::try_from(input.prevout.index)
                .ok()
                .and_then(|index| parent.tx().outputs.get(index));
            let Some(output) = output else {
                return Err(WalletError::internal(
                    "An input spends what its transaction does not have",
                ));
            };
            outputs.push(output.clone());
            continue;
        }
        let external = coin_control.and_then(|control| control.external_output(&input.prevout));
        let Some(output) = external else {
            return Ok(None);
        };
        outputs.push(output.clone());
    }
    maximum_signed_tx_size_with(st, state, tx, &outputs, coin_control)
}
