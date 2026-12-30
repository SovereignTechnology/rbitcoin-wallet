//! A transaction instead of another, that pays more (`core:src/wallet/feebumper.h`, `core:src/wallet/feebumper.cpp`).
//!
//! Not here: `TransactionCanBeBumped`, which only the GUI asks.

use std::cell::Cell;
use std::collections::BTreeMap;

use std::fmt;

use rbw_coinselect::FeeRate;
use rbw_keys::sighash::PrecomputedTransactionData;
use rbw_keys::{
    Destination, OutPoint, Script, Transaction, TxIn, TxOut, Txid, XOnlyPubKey, extract_destination,
};
use rbw_psbt::{PartiallySignedTransaction, PsbtVersion};
use rbw_script::{
    ExecutionData, ScriptError, SigVersion, SignatureChecker, TransactionSignatureChecker,
    VerifyFlags, verify_script,
};
use rbw_sign::finalize_and_extract_psbt;
use rbw_spkm::PsbtFillOptions;
use rbw_walletdb::flags::WalletFlags;

use crate::chain::{ChainError, outputs_of};
use crate::coincontrol::CoinControl;
use crate::error::WalletError;
use crate::fees::{clamp_node_feerate, clamp_node_minimum, minimum_fee_rate, required_fee};
use crate::policy::{SCALE, input_weight, int, virtual_size_of};
use crate::spend::{
    Recipient, SpendError, combined_bump_fee, create_transaction, maximum_signed_tx_size,
    outpoint_text,
};
use crate::transaction::WalletTx;
use crate::wallet::{CommitDetails, FillError, State, Storage, format_money};

/// `WALLET_INCREMENTAL_RELAY_FEE` (`core:src/wallet/wallet.h:124`).
const WALLET_INCREMENTAL_RELAY_FEE: FeeRate = FeeRate::from_sat_per_kvb(5000);

/// `feebumper::Result` without `OK` (`core:src/wallet/feebumper.h:22-30`). Nothing answers `INVALID_REQUEST`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// `INVALID_ADDRESS_OR_KEY`.
    InvalidAddressOrKey,
    /// `INVALID_PARAMETER`.
    InvalidParameter,
    /// `WALLET_ERROR`.
    WalletError,
    /// `MISC_ERROR`.
    MiscError,
}

/// Why a transaction is not bumped.
#[derive(Clone, PartialEq, Eq)]
pub enum BumpError {
    /// Core's result and its first text.
    Refused(Refusal, String),
    /// Something below.
    Wallet(WalletError),
}

impl fmt::Debug for BumpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(refusal, _) => write!(f, "Refused({refusal:?}, <redacted>)"),
            Self::Wallet(_) => f.write_str("Wallet(<redacted>)"),
        }
    }
}

impl From<WalletError> for BumpError {
    fn from(error: WalletError) -> Self {
        Self::Wallet(error)
    }
}

impl From<ChainError> for BumpError {
    fn from(error: ChainError) -> Self {
        Self::Wallet(error.into())
    }
}

fn refused<T>(refusal: Refusal, text: impl Into<String>) -> Result<T, BumpError> {
    Err(BumpError::Refused(refusal, text.into()))
}

/// A replacement that is not signed.
#[derive(Clone)]
pub struct Bump {
    /// `mtx`.
    pub tx: Transaction,
    /// `old_fee`.
    pub old_fee: i64,
    /// `new_fee`.
    pub new_fee: i64,
}

impl fmt::Debug for Bump {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Bump(<redacted>)")
    }
}

/// `SignatureWeightChecker` with its `SignatureWeights` (`core:src/wallet/feebumper.h:75-122`): how much larger the signatures could be.
struct SignatureWeightChecker<'a> {
    checker: &'a dyn SignatureChecker,
    missing: Cell<i64>,
}

impl SignatureChecker for SignatureWeightChecker<'_> {
    fn check_ecdsa_signature(
        &self,
        signature: &[u8],
        pub_key: &[u8],
        script_code: &Script,
        sig_version: SigVersion,
    ) -> bool {
        /// The largest signature.
        const LARGEST: i64 = 72;
        let valid =
            self.checker
                .check_ecdsa_signature(signature, pub_key, script_code, sig_version);
        if valid {
            let size = i64::try_from(signature.len()).unwrap_or(LARGEST);
            let scale = match sig_version {
                SigVersion::Base => i64::from(SCALE),
                SigVersion::WitnessV0 => 1,
                // Core asserts that it is neither. Taproot has no such signatures.
                SigVersion::Taproot | SigVersion::Tapscript => 0,
            };
            let missing = LARGEST.saturating_sub(size).saturating_mul(scale);
            self.missing.set(self.missing.get().saturating_add(missing));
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

/// The weight that a signed input has at most (`core:src/wallet/feebumper.cpp:218-232`), and whether its scripts are right, which
/// is not the question.
fn largest_weight(input: &TxIn, spent: &Script, checker: &dyn SignatureChecker) -> (bool, i64) {
    let checker = SignatureWeightChecker {
        checker,
        missing: Cell::new(0),
    };
    let verified = verify_script(
        &input.script_sig,
        spent,
        &input.witness,
        VerifyFlags::STANDARD,
        &checker,
    );
    let weight = input_weight(input).saturating_add(checker.missing.get());
    (verified.is_ok(), weight)
}

/// `AllInputsMine` (`core:src/wallet/receive.cpp:12-30`).
fn all_inputs_mine(st: &Storage, state: &State, tx: &Transaction) -> bool {
    tx.inputs.iter().all(|input| {
        state
            .output(&input.prevout)
            .is_some_and(|output| st.is_mine(&output.script_pub_key))
    })
}

/// `PreconditionChecks` (`core:src/wallet/feebumper.cpp:22-58`).
fn precondition_checks(
    st: &Storage,
    state: &State,
    wtx: &WalletTx,
    require_mine: bool,
) -> Result<(), BumpError> {
    let txid = wtx.txid();
    if state.has_wallet_spend(wtx.tx(), &txid) {
        return refused(
            Refusal::InvalidParameter,
            "Transaction has descendants in the wallet",
        );
    }
    if st.chain.has_descendants_in_mempool(&txid)? {
        return refused(
            Refusal::InvalidParameter,
            "Transaction has descendants in the mempool",
        );
    }
    if state.depth(wtx) != 0 {
        return refused(
            Refusal::WalletError,
            "Transaction has been mined, or is conflicted with a mined transaction",
        );
    }
    if let Some(by) = wtx.replaced_by {
        return refused(
            Refusal::WalletError,
            format!("Cannot bump transaction {txid} which was already bumped by transaction {by}"),
        );
    }
    if require_mine && !all_inputs_mine(st, state, wtx.tx()) {
        return refused(
            Refusal::WalletError,
            "Transaction contains inputs that don't belong to this wallet",
        );
    }
    Ok(())
}

/// `TransactionCanBeBumped` (`core:src/wallet/feebumper.cpp:149-158`). One that is in a block is not looked at any further.
pub fn transaction_can_be_bumped(
    st: &Storage,
    state: &State,
    txid: &Txid,
) -> Result<bool, WalletError> {
    let Some(tx) = state.wallet_tx(txid).filter(|tx| state.depth(tx) == 0) else {
        return Ok(false);
    };
    match precondition_checks(st, state, tx, true) {
        Ok(()) => Ok(true),
        Err(BumpError::Refused(..)) => Ok(false),
        Err(BumpError::Wallet(error)) => Err(error),
    }
}

/// `CheckFeeRate` (`core:src/wallet/feebumper.cpp:60-118`).
fn check_fee_rate(
    st: &Storage,
    state: &State,
    tx: &Transaction,
    new_rate: FeeRate,
    max_size: i32,
    old_fee: i64,
) -> Result<(), BumpError> {
    let mempool_min = clamp_node_minimum(
        &st.log,
        &st.args,
        FeeRate::from_sat_per_kvb(st.chain.mempool_min_fee()?),
        "mempoolminfee",
    );
    if new_rate.sat_per_kvb() < mempool_min.sat_per_kvb() {
        return refused(
            Refusal::WalletError,
            format!(
                "New fee rate ({}) is lower than the minimum fee rate ({}) to get into the mempool -- ",
                format_money(new_rate.sat_per_kvb()),
                format_money(mempool_min.sat_per_kvb())
            ),
        );
    }
    let reused: Vec<OutPoint> = tx.inputs.iter().map(|input| input.prevout).collect();
    let Some(bump_fee) = combined_bump_fee(st, state, &reused, new_rate)? else {
        return refused(
            Refusal::WalletError,
            "Failed to calculate bump fees, because unconfirmed UTXOs depend on an enormous cluster of unconfirmed transactions.",
        );
    };
    let new_total = new_rate.fee(max_size).saturating_add(bump_fee);
    let relay_incremental = clamp_node_feerate(
        &st.log,
        &st.args,
        FeeRate::from_sat_per_kvb(st.chain.relay_incremental_fee()?),
        "incrementalrelayfee",
    );
    let incremental = relay_incremental.fee(max_size);
    let min_total = old_fee.saturating_add(incremental);
    if new_total < min_total {
        return refused(
            Refusal::InvalidParameter,
            format!(
                "Insufficient total fee {}, must be at least {} (oldFee {} + incrementalFee {})",
                format_money(new_total),
                format_money(min_total),
                format_money(old_fee),
                format_money(incremental)
            ),
        );
    }
    let required = required_fee(st, max_size)?;
    if new_total < required {
        return refused(
            Refusal::InvalidParameter,
            format!(
                "Insufficient total fee (cannot be less than required fee {})",
                format_money(required)
            ),
        );
    }
    if new_total > st.args.max_tx_fee {
        return refused(
            Refusal::WalletError,
            format!(
                "Specified or calculated fee {} is too high (cannot be higher than -maxtxfee {})",
                format_money(new_total),
                format_money(st.args.max_tx_fee)
            ),
        );
    }
    Ok(())
}

/// `EstimateFeeRate` (`core:src/wallet/feebumper.cpp:120-145`): the old rate, one satoshi more as that was rounded down, and what the
/// node wants on top or will perhaps want one day. The wallet's own minimum if that is more.
fn estimate_fee_rate(
    st: &Storage,
    old: &Transaction,
    old_fee: i64,
    coin_control: &CoinControl,
) -> Result<FeeRate, ChainError> {
    let mut rate = FeeRate::from_fee(old_fee, int(virtual_size_of(old)));
    rate += FeeRate::from_sat_per_kvb(1);
    let incremental = clamp_node_feerate(
        &st.log,
        &st.args,
        FeeRate::from_sat_per_kvb(st.chain.relay_incremental_fee()?),
        "incrementalrelayfee",
    );
    rate += if incremental < WALLET_INCREMENTAL_RELAY_FEE {
        WALLET_INCREMENTAL_RELAY_FEE
    } else {
        incremental
    };
    let minimum = minimum_fee_rate(st, coin_control)?.fee_rate;
    Ok(if rate < minimum { minimum } else { rate })
}

/// The outputs of the replacement: the recipients, and where the change goes (`core:src/wallet/feebumper.cpp:248-279`).
fn recipients_of(
    state: &State,
    st: &Storage,
    outputs: &[TxOut],
    original_change_index: Option<usize>,
    coin_control: &mut CoinControl,
) -> Result<Vec<Recipient>, BumpError> {
    let mut recipients = Vec::new();
    let mut value = 0i64;
    for (index, output) in outputs.iter().enumerate() {
        let (_, destination) = extract_destination(&output.script_pub_key);
        let is_change = match original_change_index {
            Some(change) => change == index,
            None => state.output_is_change(st, output),
        };
        if is_change {
            coin_control.change_destination = destination;
        } else {
            recipients.push(Recipient {
                destination,
                amount: output.value,
                subtract_fee: false,
            });
        }
        value = value.saturating_add(output.value);
    }
    if recipients.is_empty() {
        // "that we are sending coins to a change address"
        let change = std::mem::take(&mut coin_control.change_destination);
        if matches!(change, Destination::None(_)) {
            return refused(
                Refusal::InvalidParameter,
                "Unable to create transaction. Transaction must have at least one recipient",
            );
        }
        recipients.push(Recipient {
            destination: change,
            amount: value,
            subtract_fee: true,
        });
    }
    Ok(recipients)
}

/// `CreateRateBumpTransaction` (`core:src/wallet/feebumper.cpp:160-330`). No `outputs` are those of the transaction itself.
pub fn create_rate_bump_transaction(
    st: &Storage,
    state: &State,
    txid: &Txid,
    coin_control: &CoinControl,
    require_mine: bool,
    outputs: &[TxOut],
    original_change_index: Option<u32>,
) -> Result<Bump, BumpError> {
    if !outputs.is_empty() && original_change_index.is_some() {
        return refused(
            Refusal::InvalidParameter,
            "The options 'outputs' and 'original_change_index' are incompatible. You can only either specify a new set of outputs, or designate a change output to be recycled.",
        );
    }
    let mut new_control = coin_control.clone();
    let Some(wtx) = state.wallet_tx(txid) else {
        return refused(
            Refusal::InvalidAddressOrKey,
            "Invalid or non-wallet transaction id",
        );
    };
    let tx = wtx.tx();
    let change_index =
        original_change_index.map(|index| usize::try_from(index).unwrap_or(usize::MAX));
    if change_index.is_some_and(|index| index >= tx.outputs.len()) {
        return refused(Refusal::InvalidParameter, "Change position is out of range");
    }

    // The coins it spends, which the replacement spends as well.
    //
    // Spentness is the node's to say: it is the only one with the current UTXO set, and the answer is what makes the
    // "-1 <outpoint> is already spent" refusal (WT-604), exactly as Core asks `findCoins` for every input.
    // The VALUE and the script are never the node's word (WT-608): a node that misstates an input's value moves
    // `old_fee`, the rate and the change of the replacement with it, and an understated one makes the replacement pay
    // more than the fee it reports. They come from the wallet's record where there is one, and else from the
    // transaction that made the output, checked by its txid, which commits to them.
    let prevouts: Vec<OutPoint> = tx.inputs.iter().map(|input| input.prevout).collect();
    let at_node = if prevouts.is_empty() {
        Vec::new()
    } else {
        st.chain.find_coins(&prevouts)?
    };
    for (index, input) in tx.inputs.iter().enumerate() {
        // A coin the node does not have is spent (WT-604 "already spent"), whatever the record thinks: the bump
        // is refused before any fee is computed.
        if at_node.get(index).is_none_or(Option::is_none) {
            let OutPoint { txid, index } = input.prevout;
            return refused(
                Refusal::MiscError,
                format!("{txid}:{index} is already spent"),
            );
        }
    }
    let unrecorded: Vec<OutPoint> = prevouts
        .iter()
        .filter(|prevout| state.output(prevout).is_none())
        .copied()
        .collect();
    let made: BTreeMap<OutPoint, TxOut> = unrecorded
        .iter()
        .copied()
        .zip(outputs_of(st.chain.as_ref(), &unrecorded)?)
        .filter_map(|(prevout, out)| Some((prevout, out?)))
        .collect();
    let mut coins = Vec::with_capacity(prevouts.len());
    for prevout in &prevouts {
        let Some(coin) = state.output(prevout).or_else(|| made.get(prevout)) else {
            // An output the node has and does not show (withheld, or pruned) is not taken on its word. Core's
            // refusals come first, as they would have with a coin from the node; then the one Core's
            // `CreateTransaction` gives a preselected input that is neither the wallet's nor given
            // (`core:src/wallet/spend.cpp:294`), an RPC_WALLET_ERROR by `core:src/wallet/feebumper.cpp:316-319`.
            precondition_checks(st, state, wtx, require_mine)?;
            return refused(
                Refusal::WalletError,
                format!(
                    "Unable to create transaction. Not found pre-selected input {}",
                    outpoint_text(prevout)
                ),
            );
        };
        coins.push(coin.clone());
    }
    let mut input_value = 0i64;
    let mut spent = Vec::with_capacity(tx.inputs.len());
    for (input, coin) in tx.inputs.iter().zip(coins) {
        let mine = state.is_mine_output(st, &input.prevout);
        let preset = new_control.select(input.prevout);
        if !mine {
            preset.output = Some(coin.clone());
        }
        input_value = input_value.saturating_add(coin.value);
        spent.push(coin);
    }
    let data = PrecomputedTransactionData::new(tx, spent.clone(), true)
        .ok_or_else(|| WalletError::internal("The spent outputs are not those of the inputs"))?;
    for (index, (input, spent)) in tx.inputs.iter().zip(&spent).enumerate() {
        if new_control.is_external_selected(&input.prevout) {
            let checker = TransactionSignatureChecker::new(tx, index, spent.value, Some(&data));
            let (_, weight) = largest_weight(input, &spent.script_pub_key, &checker);
            new_control.set_input_weight(input.prevout, weight);
        }
    }
    precondition_checks(st, state, wtx, require_mine)?;

    let old_fee = input_value.saturating_sub(crate::spend::output_value(tx));
    let new_outputs = if outputs.is_empty() {
        &tx.outputs
    } else {
        outputs
    };
    let recipients = recipients_of(state, st, new_outputs, change_index, &mut new_control)?;

    if let Some(rate) = coin_control.fee_rate {
        // Without scripts and witnesses: the dummy signer wants none at foreign inputs.
        let mut unsigned = tx.clone();
        for input in &mut unsigned.inputs {
            input.script_sig = Script::new();
            input.witness.clear();
        }
        unsigned.outputs = new_outputs.to_vec();
        // Core's size that is not known.
        let max_size = maximum_signed_tx_size(st, state, &unsigned, Some(&new_control))?
            .map_or(-1, |size| int(size.virtual_size));
        check_fee_rate(st, state, &unsigned, rate, max_size, old_fee)?;
    } else {
        new_control.fee_rate = Some(estimate_fee_rate(st, tx, old_fee, &new_control)?);
    }

    // "bip125 doesn't require all the inputs in the replaced transaction to be used in the replacement transaction, but it's
    // very important for wallets to make sure that happens". They are selected already.
    for input in &tx.inputs {
        new_control.select(input.prevout);
    }
    new_control.allow_other_inputs = true;
    // "We cannot source new unconfirmed inputs(bip125 rule 2)"
    new_control.min_depth = 1;

    match create_transaction(st, state, &recipients, None, &new_control, false) {
        Ok(created) => Ok(Bump {
            tx: created.tx,
            old_fee,
            new_fee: created.fee,
        }),
        Err(SpendError::Refused(text)) => refused(
            Refusal::WalletError,
            format!("Unable to create transaction. {text}"),
        ),
        Err(SpendError::Wallet(error)) => Err(error.into()),
    }
}

/// `SignTransaction` (`core:src/wallet/feebumper.cpp:332-350`). An external signer's exception is an error.
pub fn sign_transaction(
    st: &Storage,
    state: &State,
    tx: &mut Transaction,
) -> Result<bool, WalletError> {
    if !st.is_flag_set(WalletFlags::EXTERNAL_SIGNER) {
        return Ok(state.sign_own_transaction(st, tx));
    }
    let mut psbt = PartiallySignedTransaction::new(tx, PsbtVersion::V2);
    let fill = |sign| PsbtFillOptions {
        sign,
        sighash_type: None,
        finalize: true,
        bip32_derivs: !sign,
    };
    let _ = state.fill_psbt(st, &mut psbt, &fill(false));
    match state.fill_psbt(st, &mut psbt, &fill(true)) {
        Ok(_) => {}
        Err(FillError::Psbt(_)) => return Ok(false),
        Err(FillError::Signer(error)) => return Err(error.into()),
    }
    Ok(match finalize_and_extract_psbt(&mut psbt) {
        Some(signed) => {
            *tx = signed;
            true
        }
        None => false,
    })
}

/// `CommitTransaction` (`core:src/wallet/feebumper.cpp:352-381`): what went wrong with the mark of the old transaction, if anything did.
pub fn commit_transaction(
    st: &Storage,
    state: &mut State,
    txid: &Txid,
    tx: &Transaction,
) -> Result<Vec<String>, BumpError> {
    let Some(old) = state.wallet_tx(txid) else {
        return refused(Refusal::MiscError, "Invalid or non-wallet transaction id");
    };
    precondition_checks(st, state, old, false)?;
    let details = CommitDetails {
        replaces: Some(*txid),
        comment: old.comment.clone(),
        comment_to: old.comment_to.clone(),
        messages: old.messages.clone(),
        payment_requests: old.payment_requests.clone(),
    };
    state.commit_transaction(st, tx, &details)?;
    // Core's chain always answers. What is committed stays so, and only the mark is missing.
    let marked = match state.mark_replaced(st, txid, &tx.txid()) {
        Err(WalletError::Chain(_)) => false,
        marked => marked?,
    };
    Ok(if marked {
        Vec::new()
    } else {
        vec!["Created new bumpfee transaction but could not mark the original transaction as replaced".to_owned()]
    })
}

#[cfg(test)]
mod tests {
    use rbw_coreutil::try_parse_hex;
    use rbw_sign::DummySignatureChecker;

    use super::*;

    fn bytes(hex: &str) -> Vec<u8> {
        try_parse_hex(hex).unwrap()
    }

    fn check(script_sig: &str, witness: &[&str], spent: &str, expected: i64) {
        let input = TxIn {
            script_sig: Script::from(bytes(script_sig)),
            witness: witness.iter().map(|item| bytes(item)).collect(),
            ..TxIn::default()
        };
        let spent = Script::from(bytes(spent));
        assert_eq!(
            largest_weight(&input, &spent, &DummySignatureChecker),
            (true, expected)
        );
    }

    /// `core:src/wallet/test/feebumper_tests.cpp:42-52`.
    #[test]
    fn external_max_weight_test() {
        // P2PKH.
        check(
            "453042021f03c8957c5ce12940ee6e3333ecc3f633d9a1ac53a55b3ce0351c617fa96abe021f0dccdcce3ef45a63998be9ec748b561baf077b8e862941d0cd5ec08f5afe68012102fccfeb395f0ecd3a77e7bc31c3bc61dc987418b18e395d441057b42ca043f22c",
            &[],
            "76a914f60dcfd3392b28adc7662669603641f578eed72d88ac",
            593,
        );
        // P2SH-P2WPKH.
        check(
            "160014001dca1b22c599b5a56a87c78417ad2ff39552f1",
            &[
                "3042021f5443c58eaf45f3e5ef46f8516f966b334a7d497cedda4edb2b9fad57c90c3b021f63a77cb56cde848e2e2dd20b487eec2f53101f634193786083f60b4d23a82301",
                "026cfe86116f161057deb240201d6b82ebd4f161e0200d63dc9aca65a1d6b38bb7",
            ],
            "a9147c8ab5ad7708b97ccb6b483d57aba48ee85214df87",
            364,
        );
        // P2WPKH.
        check(
            "",
            &[
                "3042021f0f8906f0394979d5b737134773e5b88bf036c7d63542301d600ab677ba5a59021f0e9fe07e62c113045fa1c1532e2914720e8854d189c4f5b8c88f57956b704401",
                "0359edba11ed1a0568094a6296a16c4d5ee4c8cfe2f5e2e6826871b5ecf8188f79",
            ],
            "00149961a78658030cc824af4c54fbf5294bec0cabdd",
            272,
        );
        // P2WSH HTLC.
        check(
            "",
            &[
                "3042021f5c4c29e6b686aae5b6d0751e90208592ea96d26bc81d78b0d3871a94a21fa8021f74dc2f971e438ccece8699c8fd15704c41df219ab37b63264f2147d15c34d801",
                "01",
                "6321024cf55e52ec8af7866617dc4e7ff8433758e98799906d80e066c6f32033f685f967029000b275210214827893e2dcbe4ad6c20bd743288edad21100404eb7f52ccd6062fd0e7808f268ac",
            ],
            "002089e84892873c679b1129edea246e484fd914c2601f776d4f2f4a001eb8059703",
            318,
        );
    }
}
