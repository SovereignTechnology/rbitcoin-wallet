//! What the caller says about a transaction the wallet makes: `CCoinControl` (`core:src/wallet/coincontrol.h`,
//! `core:src/wallet/coincontrol.cpp`).

use std::collections::BTreeMap;
use std::fmt;

use rbw_coinselect::FeeRate;
use rbw_descriptor::{FlatSigningProvider, OutputType};
use rbw_keys::transaction::CURRENT_VERSION;
use rbw_keys::{Destination, OutPoint, Script, TxOut};

use crate::wallet::WalletArgs;

/// `DEFAULT_MIN_DEPTH` (`core:src/wallet/coincontrol.h:21`).
pub const DEFAULT_MIN_DEPTH: i32 = 0;

/// `DEFAULT_MAX_DEPTH` (`core:src/wallet/coincontrol.h:22`).
pub const DEFAULT_MAX_DEPTH: i32 = 9_999_999;

/// `DEFAULT_WALLET_TX_VERSION` (`core:src/wallet/coincontrol.h:24`).
pub const DEFAULT_WALLET_TX_VERSION: u32 = CURRENT_VERSION;

/// `FeeEstimateMode` (`core:src/util/fees.h:18-22`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FeeEstimateMode {
    /// What the transaction's replaceability says.
    #[default]
    Unset,
    /// The lower estimate.
    Economical,
    /// The higher estimate.
    Conservative,
}

impl FeeEstimateMode {
    /// `FeeModeFromString` (`core:src/common/messages.cpp:85-95`).
    pub fn from_name(name: &[u8]) -> Option<Self> {
        [
            ("unset", Self::Unset),
            ("economical", Self::Economical),
            ("conservative", Self::Conservative),
        ]
        .into_iter()
        .find(|(text, _)| text.as_bytes().eq_ignore_ascii_case(name))
        .map(|(_, mode)| mode)
    }
}

/// An input the caller wants to have: `PreselectedInput` (`core:src/wallet/coincontrol.h:29-79`).
#[derive(Clone, Default)]
pub struct PreselectedInput {
    /// The output it spends, when that is not the wallet's.
    pub output: Option<TxOut>,
    /// Its weight.
    pub weight: Option<i64>,
    /// Its sequence number.
    pub sequence: Option<u32>,
    /// Its script.
    pub script_sig: Option<Script>,
    /// Its witness.
    pub script_witness: Option<Vec<Vec<u8>>>,
    /// Its place among the inputs.
    pub position: Option<u32>,
}

impl fmt::Debug for PreselectedInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PreselectedInput(<redacted>)")
    }
}

/// `CCoinControl` (`core:src/wallet/coincontrol.h:82-187`). `Debug` shows nothing of it.
#[derive(Clone)]
pub struct CoinControl {
    /// `destChange`: where change goes, if not to an address of the wallet's choice.
    pub change_destination: Destination,
    /// `m_change_type`: the type of the wallet's change address.
    pub change_type: Option<OutputType>,
    /// `m_include_unsafe_inputs`.
    pub include_unsafe_inputs: bool,
    /// `m_allow_other_inputs`: inputs may be added to those that are selected.
    pub allow_other_inputs: bool,
    /// `fOverrideFeeRate`: the fee rate is used as it is.
    pub override_fee_rate: bool,
    /// `m_feerate`.
    pub fee_rate: Option<FeeRate>,
    /// `m_confirm_target`.
    pub confirm_target: Option<u32>,
    /// `m_signal_bip125_rbf`.
    pub signal_bip125_rbf: Option<bool>,
    /// `m_avoid_partial_spends`.
    pub avoid_partial_spends: bool,
    /// `m_avoid_address_reuse`.
    pub avoid_address_reuse: bool,
    /// `m_fee_mode`.
    pub fee_mode: FeeEstimateMode,
    /// `m_min_depth`.
    pub min_depth: i32,
    /// `m_max_depth`.
    pub max_depth: i32,
    /// `m_external_provider`: the keys and scripts of outputs that are not the wallet's, for their sizes.
    pub external_provider: FlatSigningProvider,
    /// `m_version`.
    pub version: u32,
    /// `m_locktime`.
    pub lock_time: Option<u32>,
    /// `m_max_tx_weight`.
    pub max_tx_weight: Option<i32>,
    /// `m_selected`.
    selected: BTreeMap<OutPoint, PreselectedInput>,
    /// `m_selection_pos`.
    selection_position: u32,
}

impl fmt::Debug for CoinControl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoinControl(<redacted>)")
    }
}

impl CoinControl {
    /// `CCoinControl()` (`core:src/wallet/coincontrol.cpp:10-13`), which reads `-avoidpartialspends`.
    pub fn new(args: &WalletArgs) -> Self {
        Self {
            change_destination: Destination::default(),
            change_type: None,
            include_unsafe_inputs: false,
            allow_other_inputs: true,
            override_fee_rate: false,
            fee_rate: None,
            confirm_target: None,
            signal_bip125_rbf: None,
            avoid_partial_spends: args.avoid_partial_spends,
            avoid_address_reuse: false,
            fee_mode: FeeEstimateMode::Unset,
            min_depth: DEFAULT_MIN_DEPTH,
            max_depth: DEFAULT_MAX_DEPTH,
            external_provider: FlatSigningProvider::new(),
            version: DEFAULT_WALLET_TX_VERSION,
            lock_time: None,
            max_tx_weight: None,
            selected: BTreeMap::new(),
            selection_position: 0,
        }
    }

    /// `HasSelected`.
    pub fn has_selected(&self) -> bool {
        !self.selected.is_empty()
    }

    /// `IsSelected`.
    pub fn is_selected(&self, outpoint: &OutPoint) -> bool {
        self.selected.contains_key(outpoint)
    }

    /// `IsExternalSelected`.
    pub fn is_external_selected(&self, outpoint: &OutPoint) -> bool {
        self.external_output(outpoint).is_some()
    }

    /// `GetExternalOutput`.
    pub fn external_output(&self, outpoint: &OutPoint) -> Option<&TxOut> {
        self.selected.get(outpoint)?.output.as_ref()
    }

    /// `Select` (`core:src/wallet/coincontrol.cpp:40-46`).
    pub fn select(&mut self, outpoint: OutPoint) -> &mut PreselectedInput {
        let input = self.selected.entry(outpoint).or_default();
        input.position = Some(self.selection_position);
        self.selection_position = self.selection_position.saturating_add(1);
        input
    }

    /// `UnSelect`.
    pub fn unselect(&mut self, outpoint: &OutPoint) {
        self.selected.remove(outpoint);
    }

    /// `UnSelectAll`.
    pub fn unselect_all(&mut self) {
        self.selected.clear();
    }

    /// `ListSelected`.
    pub fn list_selected(&self) -> Vec<OutPoint> {
        self.selected.keys().copied().collect()
    }

    /// `SetInputWeight`.
    pub fn set_input_weight(&mut self, outpoint: OutPoint, weight: i64) {
        self.selected.entry(outpoint).or_default().weight = Some(weight);
    }

    /// `GetInputWeight`.
    pub fn input_weight(&self, outpoint: &OutPoint) -> Option<i64> {
        self.selected.get(outpoint)?.weight
    }

    /// `GetSequence`.
    pub fn sequence(&self, outpoint: &OutPoint) -> Option<u32> {
        self.selected.get(outpoint)?.sequence
    }

    /// `GetScripts`: the script and the witness.
    pub fn scripts(&self, outpoint: &OutPoint) -> (Option<&Script>, Option<&Vec<Vec<u8>>>) {
        self.selected.get(outpoint).map_or((None, None), |input| {
            (input.script_sig.as_ref(), input.script_witness.as_ref())
        })
    }

    /// `HasSelectedOrder`.
    pub fn has_selected_order(&self) -> bool {
        self.selection_position > 0
    }

    /// `GetSelectionPos`.
    pub fn selection_position(&self, outpoint: &OutPoint) -> Option<u32> {
        self.selected.get(outpoint)?.position
    }
}
