//! What the wallet does about transactions it makes itself (`core:src/wallet/wallet.cpp:2296-2402`, `:2720-2753`).

use std::fmt;
use std::sync::Arc;

use rbw_coreutil::hex_str;
use rbw_descriptor::OutputType;
use rbw_keys::amount::COIN;
use rbw_keys::transaction::SEQUENCE_FINAL;
use rbw_keys::{Destination, Transaction, Txid};
use rbw_spkm::{ScriptPubKeyMan, SpkmError};

use super::keys::no_addresses;
use super::{Manager, State, Storage};
use crate::chain::TxBroadcast;
use crate::error::WalletError;
use crate::spend::{Recipient, SpendError};
use crate::transaction::TxState;

/// What `CommitTransaction` writes to the transaction.
#[derive(Clone, Default)]
pub struct CommitDetails {
    /// `replaces_txid`.
    pub replaces: Option<Txid>,
    /// `comment`.
    pub comment: Option<Vec<u8>>,
    /// `comment_to`.
    pub comment_to: Option<Vec<u8>>,
    /// `messages`.
    pub messages: Vec<Vec<u8>>,
    /// `payment_requests`.
    pub payment_requests: Vec<Vec<u8>>,
}

impl fmt::Debug for CommitDetails {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CommitDetails(<redacted>)")
    }
}

/// `CTransaction::ToString` without the last newline (`core:src/primitives/transaction.cpp:21-66`, `:115-131`,
/// `core:src/script/script.cpp:288-298`).
fn text_of(tx: &Transaction, txid: &Txid) -> String {
    let short = |text: &str, len: usize| -> String { text.chars().take(len).collect() };
    let mut text = format!(
        "CTransaction(hash={}, ver={}, vin.size={}, vout.size={}, nLockTime={})",
        short(&txid.to_string(), 10),
        tx.version,
        tx.inputs.len(),
        tx.outputs.len(),
        tx.lock_time
    );
    for input in &tx.inputs {
        let sequence = match input.sequence {
            SEQUENCE_FINAL => String::new(),
            sequence => format!(", nSequence={sequence}"),
        };
        text.push_str(&format!(
            "\n    CTxIn(COutPoint({}, {}), scriptSig={}{sequence})",
            short(&input.prevout.txid.to_string(), 10),
            input.prevout.index,
            short(&hex_str(input.script_sig.as_bytes()), 24)
        ));
    }
    for input in &tx.inputs {
        let items: Vec<String> = input.witness.iter().map(|item| hex_str(item)).collect();
        text.push_str(&format!("\n    CScriptWitness({})", items.join(", ")));
    }
    for output in &tx.outputs {
        text.push_str(&format!(
            "\n    CTxOut(nValue={}.{:08}, scriptPubKey={})",
            output.value.checked_div(COIN).unwrap_or_default(),
            output.value.checked_rem(COIN).unwrap_or_default(),
            short(&hex_str(output.script_pub_key.as_bytes()), 30)
        ));
    }
    text
}

impl State {
    /// `TransactionChangeType` (`core:src/wallet/wallet.cpp:2296-2355`).
    pub fn transaction_change_type(
        &self,
        st: &Storage,
        change_type: Option<OutputType>,
        recipients: &[Recipient],
    ) -> OutputType {
        if let Some(change_type) = change_type {
            return change_type;
        }
        let default = st.args.address_type;
        if default == OutputType::Legacy {
            return OutputType::Legacy;
        }
        let any = |wanted: fn(&Destination) -> bool| {
            recipients
                .iter()
                .any(|recipient| wanted(&recipient.destination))
        };
        let has = |kind| self.script_pub_key_man(kind, true).is_some();
        let kinds: [(OutputType, bool); 4] = [
            (
                OutputType::Bech32m,
                any(|to| matches!(to, Destination::WitnessV1Taproot(_))),
            ),
            (
                OutputType::Bech32,
                any(|to| matches!(to, Destination::WitnessV0KeyHash(_))),
            ),
            (
                OutputType::P2shSegwit,
                any(|to| matches!(to, Destination::ScriptHash(_))),
            ),
            (
                OutputType::Legacy,
                any(|to| matches!(to, Destination::PubKeyHash(_))),
            ),
        ];
        for (kind, any_such) in kinds {
            if any_such && has(kind) {
                return kind;
            }
        }
        for kind in [OutputType::Bech32m, OutputType::Bech32] {
            if has(kind) {
                return kind;
            }
        }
        default
    }

    /// `CommitTransaction` (`core:src/wallet/wallet.cpp:2357-2402`): the transaction is the wallet's, and goes to the mempool if it can. It is
    /// the wallet's as well when the mempool does not take it, or when the node does not answer.
    pub fn commit_transaction(
        &mut self,
        st: &Storage,
        tx: &Transaction,
        details: &CommitDetails,
    ) -> Result<(), WalletError> {
        let txid = tx.txid();
        st.wallet_log_private(format!("CommitTransaction:\n{}", text_of(tx, &txid)));

        let mut update = |wtx: &mut crate::transaction::WalletTx, _new: bool| {
            if details.replaces.is_some() {
                wtx.replaces = details.replaces;
            }
            if details.comment.is_some() {
                wtx.comment.clone_from(&details.comment);
            }
            if details.comment_to.is_some() {
                wtx.comment_to.clone_from(&details.comment_to);
            }
            if !details.messages.is_empty() {
                wtx.messages.clone_from(&details.messages);
            }
            if !details.payment_requests.is_empty() {
                wtx.payment_requests.clone_from(&details.payment_requests);
            }
            true
        };
        let inactive = TxState::Inactive { abandoned: false };
        let known = self.wallet_tx(&txid).is_some();
        if let Err(error) = self.add_to_wallet(st, tx, inactive, Some(&mut update), None) {
            if known || !matches!(error, WalletError::Fatal(_)) {
                return Err(error);
            }
            // It is in memory and not in the file. Nothing sends it in the moment that is left to the process.
            if let Some(wtx) = self.txs.get_mut(&txid) {
                wtx.state = TxState::Inactive { abandoned: true };
            }
            return Err(WalletError::Fatal(
                "The payment could not be written to the wallet file. It was not sent, and it will not be. The wallet is closed and has to be loaded again",
            ));
        }

        for input in &tx.inputs {
            // Core's `at()`.
            let Some(coin) = self.wallet_tx(&input.prevout.txid) else {
                return Err(WalletError::Exception("map::at".to_owned()));
            };
            coin.mark_dirty();
        }

        if !st.broadcasts() {
            return Ok(());
        }
        // Core's chain always answers. From here on nothing is to be undone, so a chain that is away is one that did not take it.
        let refused = match self.submit_tx(st, &txid, TxBroadcast::MempoolAndBroadcastToAll) {
            Ok((true, _)) => return Ok(()),
            Ok((false, text)) => text,
            Err(WalletError::Chain(error)) => error.to_string(),
            Err(error) => return Err(error),
        };
        st.wallet_log(format!(
            "CommitTransaction(): Transaction cannot be broadcast immediately, {refused}"
        ));
        Ok(())
    }
}

/// `ReserveDestination` (`core:src/wallet/wallet.h:197-233`): an address that goes back when it is not kept.
pub struct ReserveDestination<'a> {
    st: &'a Storage,
    output_type: OutputType,
    reserved: Option<(Manager, i64, Destination)>,
}

impl fmt::Debug for ReserveDestination<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReserveDestination(<redacted>)")
    }
}

impl<'a> ReserveDestination<'a> {
    /// One without an address.
    pub fn new(st: &'a Storage, output_type: OutputType) -> Self {
        Self {
            st,
            output_type,
            reserved: None,
        }
    }

    /// `GetReservedDestination` (`core:src/wallet/wallet.cpp:2720-2735`).
    pub fn reserve(&mut self, state: &State, internal: bool) -> Result<Destination, SpendError> {
        let Some(manager) = state.script_pub_key_man(self.output_type, internal) else {
            return Err(no_addresses(self.output_type).into());
        };
        if let Some((_, _, destination)) = &self.reserved {
            return Ok(destination.clone());
        }
        let (destination, index) =
            manager.get_reserved_destination(self.st, self.output_type, internal)?;
        self.reserved = Some((Arc::clone(&manager), index, destination.clone()));
        Ok(destination)
    }

    /// `KeepDestination` (`core:src/wallet/wallet.cpp:2737-2744`).
    pub fn keep(&mut self) {
        if let Some((manager, index, _)) = self.reserved.take() {
            manager.keep_destination(index, self.output_type);
        }
    }

    /// `ReturnDestination` (`core:src/wallet/wallet.cpp:2746-2753`).
    pub fn give_back(&mut self) -> Result<(), SpkmError> {
        match self.reserved.take() {
            Some((manager, index, destination)) => {
                manager.return_destination(self.st, index, false, &destination)
            }
            None => Ok(()),
        }
    }
}

impl Drop for ReserveDestination<'_> {
    fn drop(&mut self) {
        let _ = self.give_back();
    }
}
