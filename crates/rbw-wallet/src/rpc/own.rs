//! The methods that Core does not have (`spec/08-gui.md` section 7): what Bitcoin-Qt reads and writes through
//! `interfaces::Wallet` and no RPC gives (`core:src/wallet/interfaces.cpp`).

use rbw_coreutil::hex_str;
use rbw_json::Value;
use rbw_keys::amount::money_range;
use rbw_keys::destination::is_valid_destination;
use rbw_keys::{Destination, Txid, extract_destination, key_io};
use rbw_rpc_model::{RpcErrorCode, value_from_amount};
use rbw_rpc_util::{parse_hash, parse_hex, put};
use rbw_walletdb::records::{Purpose, ReceiveRequest};
use rbw_walletdb::wallet_tx::TxState;

use super::util::{destination, push, strings, text};
use super::{Fail, Outcome, Request, error};
use crate::feebumper::transaction_can_be_bumped;
use crate::wallet::Storage;

/// How many bytes the payment requests of a wallet have together at most. All of them go into one answer, with two
/// letters for each byte, and that can have 256 MiB.
const MOST_REQUESTS: usize = if cfg!(test) { 2000 } else { 64 * 1024 * 1024 };

/// The highest number that a payment request can have. Whoever makes the next one counts on from the highest that is
/// there, Bitcoin-Qt in 63 bits (`core:src/qt/recentrequeststablemodel.cpp:173-186`), and must not come to an end.
const LAST_ID: i64 = (1 << 53) - 1;

fn invalid(text: &str) -> Fail {
    error(RpcErrorCode::InvalidParameter, text)
}

fn txid(value: &Value) -> Result<Txid, Fail> {
    Ok(Txid(parse_hash(value, "txid")?))
}

fn not_in_wallet() -> Fail {
    error(
        RpcErrorCode::InvalidAddressOrKey,
        "Invalid or non-wallet transaction id",
    )
}

fn flags(items: impl IntoIterator<Item = bool>) -> Value {
    let mut array = Value::array();
    for item in items {
        push(&mut array, Value::bool(item));
    }
    array
}

/// `rbw_listreceiverequests`: `getAddressReceiveRequests` (`core:src/wallet/interfaces.cpp:214-217`).
pub(super) fn list_receive_requests(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    let guard = wallet.lock();
    let requests = guard.state.address_receive_requests();
    Ok(strings(
        requests.iter().map(|request| hex_str(request.expose())),
    ))
}

/// Whether Bitcoin-Qt can read a request, and finds in it what it is stored under. It reads all of them when it opens
/// the wallet, and one that it cannot read ends it (`core:src/qt/recentrequeststablemodel.cpp:189-204`). What it writes
/// for an amount is only sure for one that there can be (`core:src/qt/bitcoinunits.cpp:93`).
fn is_request_for(st: &Storage, value: &[u8], address: &Destination, id: &str) -> bool {
    ReceiveRequest::decode(value).is_ok_and(|request| {
        (1..=LAST_ID).contains(&request.id)
            && money_range(request.amount)
            && request.id.to_string() == id
            && key_io::decode_destination(&request.address, st.params)
                .is_ok_and(|found| found == *address)
    })
}

/// `rbw_setreceiverequest`: `setAddressReceiveRequest` (`core:src/wallet/interfaces.cpp:218-235`).
pub(super) fn set_receive_request(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    let mut guard = wallet.lock();
    let (st, state) = guard.split();
    let address = destination(st, request.param(0), "Invalid Bitcoin address")?;
    let id = text(request.param(1))?;
    let value = request.param(2).get_str_bytes()?;
    if value.is_empty() {
        if state.find_address_book_entry(&address, true).is_none() {
            // There is nothing to take out, and Core's function would make an entry for the address.
            return Ok(Value::bool(true));
        }
        let mut batch = st.batch()?;
        let done = state.erase_address_receive_request(st, &mut batch, &address, id);
        return Ok(Value::bool(done));
    }
    if !st.is_mine_destination(&address) {
        return Err(invalid("The address does not belong to this wallet"));
    }
    let value = parse_hex(value, "value")?;
    if !is_request_for(st, &value, &address, id) {
        return Err(invalid(
            "The value is not a payment request with this address and id",
        ));
    }
    let held = state.address_receive_requests_len(&address, id);
    if held.saturating_add(value.len()) > MOST_REQUESTS {
        return Err(error(
            RpcErrorCode::WalletError,
            "The wallet has too many payment requests: take some out first",
        ));
    }
    let mut batch = st.batch()?;
    let done = state.set_address_receive_request(st, &mut batch, &address, id, &value);
    Ok(Value::bool(done))
}

/// `rbw_deleteaddressbookentry`: `delAddressBook`, for the entries that Bitcoin-Qt lets go
/// (`core:src/qt/addresstablemodel.cpp:396-408`).
pub(super) fn delete_address_book_entry(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    let mut guard = wallet.lock();
    let (st, state) = guard.split();
    let address = destination(st, request.param(0), "Invalid Bitcoin address")?;
    let entry = state
        .find_address_book_entry(&address, false)
        .ok_or_else(|| invalid("The address is not in the address book"))?;
    if entry.purpose == Some(Purpose::Receive) || st.is_mine_destination(&address) {
        return Err(invalid("A receiving address cannot be deleted"));
    }
    if !state.del_address_book(st, &address)? {
        return Err(error(
            RpcErrorCode::WalletError,
            "The address book entry could not be deleted",
        ));
    }
    Ok(Value::NULL)
}

/// `rbw_gettxdetails`: `MakeWalletTx` and `MakeWalletTxStatus` (`core:src/wallet/interfaces.cpp:56-105`) without what
/// `gettransaction` has, `transactionCanBeAbandoned` and `transactionCanBeBumped` (`:274-282`).
pub(super) fn get_tx_details(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    wallet.block_until_synced_to_current_chain()?;
    let guard = wallet.lock();
    let (st, state) = (&guard.storage, &guard.state);
    let txid = txid(request.param(0))?;
    let tx = state.wallet_tx(&txid).ok_or_else(not_in_wallet)?;
    let (inputs, outputs) = (&tx.tx().inputs, &tx.tx().outputs);

    let mut entry = Value::object();
    let amounts = [
        ("credit", state.cached_tx_credit(st, tx, true)?),
        ("debit", state.cached_tx_debit(tx, true)?),
        // As for the marks below, what counts is what is change now: a label makes an address none.
        ("change", state.tx_change(st, tx.tx())?),
    ];
    for (name, amount) in amounts {
        put(&mut entry, name, value_from_amount(amount));
    }
    let mine = |prevout| state.is_mine_output(st, prevout);
    put(
        &mut entry,
        "txin_is_mine",
        flags(inputs.iter().map(|input| mine(&input.prevout))),
    );
    put(
        &mut entry,
        "txout_is_mine",
        flags(outputs.iter().map(|out| st.is_mine(&out.script_pub_key))),
    );
    put(
        &mut entry,
        "txout_is_change",
        flags(outputs.iter().map(|out| state.output_is_change(st, out))),
    );
    put(
        &mut entry,
        "txout_address_is_mine",
        flags(outputs.iter().map(|out| {
            let (found, address) = extract_destination(&out.script_pub_key);
            found && st.is_mine_destination(&address)
        })),
    );
    let mut spent = Value::array();
    for input in inputs {
        let mut item = Value::object();
        if let Some(out) = state.output(&input.prevout) {
            put(&mut item, "amount", value_from_amount(out.value));
            let (found, address) = extract_destination(&out.script_pub_key);
            if found && is_valid_destination(&address) {
                put(&mut item, "address", Value::str(st.encode(&address)));
            }
        }
        put(&mut item, "is_mine", Value::bool(mine(&input.prevout)));
        push(&mut spent, item);
    }
    put(&mut entry, "inputs", spent);

    for (name, value) in [("from", &tx.from), ("message", &tx.message)] {
        if let Some(value) = value {
            put(&mut entry, name, Value::str(value.clone()));
        }
    }
    put(
        &mut entry,
        "messages",
        strings(tx.messages.iter().map(Vec::as_slice)),
    );
    put(
        &mut entry,
        "payment_requests",
        strings(tx.payment_requests.iter().map(|bytes| hex_str(bytes))),
    );

    put(
        &mut entry,
        "confirmations",
        Value::int(state.depth(tx).into()),
    );
    if let TxState::Confirmed { height, .. } | TxState::BlockConflicted { height, .. } = tx.state {
        put(&mut entry, "block_height", Value::int(height.into()));
    }
    put(
        &mut entry,
        "blocks_to_maturity",
        Value::int(state.blocks_to_maturity(tx).into()),
    );
    let answers = [
        ("in_mempool", tx.in_mempool()),
        ("is_trusted", state.cached_tx_is_trusted(st, tx)),
        ("is_abandoned", tx.is_abandoned()),
        ("can_abandon", state.transaction_can_be_abandoned(&txid)),
        ("can_bump", transaction_can_be_bumped(st, state, &txid)?),
    ];
    for (name, answer) in answers {
        put(&mut entry, name, Value::bool(answer));
    }
    Ok(entry)
}

/// `rbw_settxmessages`: the messages that Bitcoin-Qt hands to `commitTransaction`
/// (`core:src/wallet/interfaces.cpp:269-273`), for a transaction that `send` has committed.
pub(super) fn set_tx_messages(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    let mut guard = wallet.lock();
    let (st, state) = guard.split();
    let txid = txid(request.param(0))?;
    let mut messages = Vec::new();
    for message in request.param(1).get_array()?.values() {
        messages.push(message.get_str_bytes()?.to_vec());
    }
    if state.wallet_tx(&txid).is_none() {
        return Err(not_in_wallet());
    }
    if !state.set_messages(st, &txid, &messages)? {
        return Err(error(
            RpcErrorCode::WalletError,
            "The messages could not be stored",
        ));
    }
    Ok(Value::NULL)
}
