//! `core:src/wallet/rpc/addresses.cpp`.

use std::collections::BTreeSet;

use rbw_coreutil::hex_str;
use rbw_descriptor::{FlatSigningProvider, ScriptId, SigningProvider, infer_descriptor};
use rbw_json::Value;
use rbw_keys::hash::ripemd160;
use rbw_keys::keypath::write_hd_keypath;
use rbw_keys::solver::{TxoutType, solve};
use rbw_keys::{
    Destination, KeyId, PubKey, Script, extract_destination, key_io, script_for_destination,
};
use rbw_rpc_model::{RpcErrorCode, value_from_amount};
use rbw_rpc_util::{describe_address, put};
use rbw_spkm::ScriptPubKeyMan;
use rbw_walletdb::records::Purpose;

use super::util::{
    destination, ensure_unlocked, label_from_value, output_type, push, strings, text,
};
use super::{Fail, Outcome, Request, error};
use crate::error::WalletError;
use crate::wallet::Storage;

fn no_available_keys() -> Fail {
    error(
        RpcErrorCode::WalletError,
        "Error: This wallet has no available keys",
    )
}

fn ran_out(text: String) -> Fail {
    error(RpcErrorCode::WalletKeypoolRanOut, text)
}

/// `getnewaddress` (`core:src/wallet/rpc/addresses.cpp:21-68`).
pub(super) fn get_new_address(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    let mut guard = wallet.lock();
    let (st, state) = guard.split();
    if !state.can_get_addresses(false) {
        return Err(no_available_keys());
    }
    let label = label_from_value(request.param(0))?;
    let kind = match request.param(1) {
        given if given.is_null() => st.args.address_type,
        given => output_type(given)?,
    };
    let address = state.new_destination(st, kind, label)?.map_err(ran_out)?;
    Ok(Value::str(st.encode(&address)))
}

/// `getrawchangeaddress` (`core:src/wallet/rpc/addresses.cpp:72-113`).
pub(super) fn get_raw_change_address(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    let mut guard = wallet.lock();
    let (st, state) = guard.split();
    if !state.can_get_addresses(true) {
        return Err(no_available_keys());
    }
    let kind = match request.param(0) {
        given if given.is_null() => st.args.change_type.unwrap_or(st.args.address_type),
        given => output_type(given)?,
    };
    let address = state.new_change_destination(st, kind)?.map_err(ran_out)?;
    Ok(Value::str(st.encode(&address)))
}

/// `setlabel` (`core:src/wallet/rpc/addresses.cpp:118-153`).
pub(super) fn set_label(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    let mut guard = wallet.lock();
    let (st, state) = guard.split();
    let address = destination(st, request.param(0), "Invalid Bitcoin address")?;
    let label = label_from_value(request.param(1))?;
    let purpose = if st.is_mine_destination(&address) {
        Purpose::Receive
    } else {
        Purpose::Send
    };
    // Core does not look whether it was written.
    let _ = state.set_address_book(st, &address, label, Some(purpose))?;
    Ok(Value::NULL)
}

/// `listaddressgroupings` (`core:src/wallet/rpc/addresses.cpp:157-214`).
pub(super) fn list_address_groupings(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    wallet.block_until_synced_to_current_chain()?;
    let guard = wallet.lock();
    let (st, state) = (&guard.storage, &guard.state);
    let balances = state.address_balances(st);
    let mut groupings = Value::array();
    for grouping in state.address_groupings(st) {
        let mut group = Value::array();
        for address in &grouping {
            let mut info = Value::array();
            push(&mut info, Value::str(st.encode(address)));
            let balance = balances.get(address).copied().unwrap_or_default();
            push(&mut info, value_from_amount(balance));
            if let Some(entry) = state.find_address_book_entry(address, false) {
                push(&mut info, Value::str(entry.label()));
            }
            push(&mut group, info);
        }
        push(&mut groupings, group);
    }
    Ok(groupings)
}

/// `keypoolrefill` (`core:src/wallet/rpc/addresses.cpp:218-256`).
pub(super) fn keypool_refill(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    let mut guard = wallet.lock();
    let (st, state) = guard.split();
    let mut size = 0;
    if !request.param(0).is_null() {
        let given = request.param(0).get_int::<i32>()?;
        size = u32::try_from(given).map_err(|_| {
            error(
                RpcErrorCode::InvalidParameter,
                "Invalid parameter, expected valid size.",
            )
        })?;
    }
    ensure_unlocked(st)?;
    let _ = state.top_up_key_pool(st, size)?;
    if state.key_pool_size() < size {
        return Err(error(
            RpcErrorCode::WalletError,
            "Error refreshing keypool.",
        ));
    }
    state.refresh_all_txos(st);
    Ok(Value::NULL)
}

/// `DescribeWalletAddressVisitor` (`core:src/wallet/rpc/addresses.cpp:260-366`). It goes as deep as scripts are in each other.
struct Describe<'a> {
    st: &'a Storage,
    provider: &'a FlatSigningProvider,
}

impl Describe<'_> {
    /// `ProcessSubScript`.
    fn sub_script(&self, script: &Script, object: &mut Value) {
        let (kind, solutions) = solve(script);
        put(object, "script", Value::str(kind.name()));
        put(object, "hex", Value::str(hex_str(script.as_bytes())));
        if let (true, embedded) = extract_destination(script) {
            let mut inner = Value::object();
            describe_address(&mut inner, &embedded);
            self.destination(&embedded, &mut inner);
            put(&mut inner, "address", Value::str(self.st.encode(&embedded)));
            put(
                &mut inner,
                "scriptPubKey",
                Value::str(hex_str(script.as_bytes())),
            );
            if inner.exists("pubkey") {
                put(object, "pubkey", inner.find_value("pubkey").clone());
            }
            put(object, "embedded", inner);
        } else if kind == TxoutType::Multisig
            && let [required, pub_keys @ .., _] = solutions.as_slice()
        {
            let required = required.first().copied().unwrap_or_default();
            put(object, "sigsrequired", Value::int(required.into()));
            let pub_keys = strings(pub_keys.iter().map(|key| hex_str(key)));
            put(object, "pubkeys", pub_keys);
        }
    }

    fn pub_key(&self, hash: &[u8; 20], object: &mut Value) -> Option<PubKey> {
        let key = self.provider.get_pub_key(&KeyId(*hash))?;
        put(object, "pubkey", Value::str(hex_str(key.as_bytes())));
        Some(key)
    }

    fn script(&self, hash: &[u8; 20], object: &mut Value) {
        if let Some(script) = self.provider.get_cscript(&ScriptId(*hash)) {
            self.sub_script(&script, object);
        }
    }

    fn destination(&self, destination: &Destination, object: &mut Value) {
        match destination {
            Destination::PubKeyHash(hash) => {
                if let Some(key) = self.pub_key(hash, object) {
                    put(object, "iscompressed", Value::bool(key.is_compressed()));
                }
            }
            Destination::WitnessV0KeyHash(hash) => {
                self.pub_key(hash, object);
            }
            Destination::ScriptHash(hash) => self.script(hash, object),
            Destination::WitnessV0ScriptHash(hash) => self.script(&ripemd160(hash), object),
            Destination::None(_)
            | Destination::PubKey(_)
            | Destination::WitnessV1Taproot(_)
            | Destination::PayToAnchor
            | Destination::WitnessUnknown(_) => {}
        }
    }
}

/// `getaddressinfo` (`core:src/wallet/rpc/addresses.cpp:413-558`).
pub(super) fn get_address_info(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    let guard = wallet.lock();
    let (st, state) = (&guard.storage, &guard.state);
    let address = key_io::decode_destination(request.param(0).get_str_bytes()?, st.params)
        .map_err(|failure| {
            let message = if failure.message.is_empty() {
                "Invalid address".to_owned()
            } else {
                failure.message.to_string()
            };
            error(RpcErrorCode::InvalidAddressOrKey, message)
        })?;
    let mut result = Value::object();
    put(&mut result, "address", Value::str(st.encode(&address)));
    let script = script_for_destination(&address);
    put(
        &mut result,
        "scriptPubKey",
        Value::str(hex_str(script.as_bytes())),
    );
    let provider = state.solving_provider(st, &script);
    let mine = st.is_mine_destination(&address);
    put(&mut result, "ismine", Value::bool(mine));
    match &provider {
        Some(provider) => {
            let inferred = infer_descriptor(&script, provider, st.params);
            let solvable = inferred.is_solvable();
            put(&mut result, "solvable", Value::bool(solvable));
            if solvable {
                put(
                    &mut result,
                    "desc",
                    Value::str(inferred.to_string().expose()),
                );
            }
        }
        None => put(&mut result, "solvable", Value::bool(false)),
    }
    // Which of several managers Core takes follows from where they are in memory.
    let manager = state.script_pub_key_mans(st, &script).into_iter().next();
    if let Some(descriptor) = manager
        .as_ref()
        .and_then(|manager| manager.get_descriptor_string(st, false))
    {
        put(&mut result, "parent_desc", Value::str(descriptor.expose()));
    }
    put(&mut result, "iswatchonly", Value::bool(false));
    describe_address(&mut result, &address);
    let nothing = FlatSigningProvider::new();
    Describe {
        st,
        provider: provider.as_ref().unwrap_or(&nothing),
    }
    .destination(&address, &mut result);
    put(
        &mut result,
        "ischange",
        Value::bool(state.script_is_change(st, &script)),
    );
    if let Some(metadata) = manager.and_then(|manager| manager.get_metadata(&address)) {
        put(&mut result, "timestamp", Value::int(metadata.create_time));
        let path = write_hd_keypath(&metadata.key_origin.path, false);
        put(&mut result, "hdkeypath", Value::str(path));
        // A descriptor wallet has no seed: `hd_seed_id` is null.
        put(&mut result, "hdseedid", Value::str("0".repeat(40)));
        put(
            &mut result,
            "hdmasterfingerprint",
            Value::str(hex_str(&metadata.key_origin.fingerprint)),
        );
    }
    let mut labels = Value::array();
    if let Some(entry) = state.find_address_book_entry(&address, false) {
        push(&mut labels, Value::str(entry.label()));
    }
    put(&mut result, "labels", labels);
    Ok(result)
}

/// `getaddressesbylabel` (`core:src/wallet/rpc/addresses.cpp:562-619`).
pub(super) fn get_addresses_by_label(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    let guard = wallet.lock();
    let (st, state) = (&guard.storage, &guard.state);
    let label = label_from_value(request.param(0))?;
    let mut result = Value::object();
    let mut addresses = BTreeSet::new();
    for (address, entry) in &state.address_book {
        if entry.is_change() || entry.label() != label {
            continue;
        }
        let address = st.encode(address);
        if !addresses.insert(address.clone()) {
            return Err(WalletError::internal("Two addresses are the same text").into());
        }
        let mut value = Value::object();
        let purpose = entry.purpose.map_or("unknown", Purpose::text);
        put(&mut value, "purpose", Value::str(purpose));
        let _ = result.push_kv_end(address, value);
    }
    if result.is_empty() {
        let mut message = b"No addresses with label ".to_vec();
        message.extend_from_slice(label);
        return Err(error(RpcErrorCode::WalletInvalidLabelName, message));
    }
    Ok(result)
}

/// `walletdisplayaddress` (`core:src/wallet/rpc/addresses.cpp:680-718`).
pub(super) fn wallet_display_address(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    let guard = wallet.lock();
    let (st, state) = (&guard.storage, &guard.state);
    let address = destination(st, request.param(0), "Invalid address")?;
    state
        .display_address(st, &address)?
        .map_err(|text| error(RpcErrorCode::MiscError, text))?;
    let mut result = Value::object();
    put(&mut result, "address", request.param(0).clone());
    Ok(result)
}

/// `listlabels` (`core:src/wallet/rpc/addresses.cpp:623-674`).
pub(super) fn list_labels(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    let guard = wallet.lock();
    let mut purpose = None;
    if !request.param(0).is_null() {
        let given = text(request.param(0))?;
        if !given.is_empty() {
            purpose = Some(Purpose::from_text(given.as_bytes()).ok_or_else(|| {
                error(
                    RpcErrorCode::InvalidParameter,
                    "Invalid 'purpose' argument, must be a known purpose string, typically 'send', or 'receive'.",
                )
            })?);
        }
    }
    Ok(strings(guard.state.list_addr_book_labels(purpose)))
}
