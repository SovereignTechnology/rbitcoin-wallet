//! `core:src/wallet/rpc/wallet.cpp`.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::Arc;

use rbw_coreutil::hex_str;
use rbw_descriptor::{ExtPubKeySet, FlatSigningProvider, parse};
use rbw_json::Value;
use rbw_keys::bip32::derive_ext_key;
use rbw_keys::keypath::{format_hd_keypath, has_hardened_derivation, parse_hd_keypath};
use rbw_keys::transaction::decode_hex_tx;
use rbw_keys::{ExtKey, OutPoint, SecretString, key_io};
use rbw_rpc_model::{RpcErrorCode, value_from_amount};
use rbw_rpc_util::put;
use rbw_spkm::{ScriptPubKeyMan, UNKNOWN_TIME, WalletDescriptor, generate_wallet_descriptor};
use rbw_walletdb::flags::WalletFlags;
use rbw_walletdb::sqlite::Settings;
use zeroize::Zeroizing;

use super::sign::find_coins;
use super::util::{
    append_last_processed_block, ensure_unlocked, flag, handle_wallet_error, optional_flag,
    output_type, passphrase, push, push_warnings, size, strings, text, unique_wallet_name,
};
use super::{Fail, Outcome, Request, error};
use crate::error::WalletError;
use crate::wallet::keys::new_master_key;
use crate::wallet::scan::RescanReserver;
use crate::wallet::{CreateOptions, HdKeyFilter, MUTABLE_WALLET_FLAGS};

/// `WALLET_FLAG_CAVEATS` (`core:src/wallet/rpc/wallet.cpp:36-41`).
const AVOID_REUSE_CAVEAT: &str = "You need to rescan the blockchain in order to correctly mark used destinations in the past. Until this is done, some destinations may be considered unused, even if the opposite is the case.";

/// `latest_legacy_wallet_minversion`.
const WALLET_VERSION: i64 = 169_900;

/// `STRING_TO_WALLET_FLAG`: every flag by its name.
fn flag_by_name(name: &str) -> Option<u64> {
    (0..u64::BITS)
        .map(|bit| 1 << bit)
        .filter(|bit| WalletFlags::KNOWN & bit != 0)
        .find(|bit| WalletFlags::new(*bit).is_some_and(|flags| flags.names() == [name]))
}

/// `getwalletinfo` (`core:src/wallet/rpc/wallet.cpp:43-141`).
pub(super) fn get_wallet_info(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    wallet.block_until_synced_to_current_chain()?;
    let guard = wallet.lock();
    let (st, state) = (&guard.storage, &guard.state);
    let mut result = Value::object();
    let external = state.keypool_count_external_keys();
    let has = |flag: u64| Value::bool(st.is_flag_set(flag));
    put(&mut result, "walletname", Value::str(st.name.clone()));
    put(&mut result, "walletversion", Value::int(WALLET_VERSION));
    put(&mut result, "format", Value::str("sqlite"));
    put(&mut result, "txcount", size(state.txs.len()));
    put(&mut result, "keypoolsize", Value::uint(external.into()));
    let internal = state.key_pool_size().saturating_sub(external);
    put(
        &mut result,
        "keypoolsize_hd_internal",
        Value::uint(internal.into()),
    );
    if st.has_encryption_keys() {
        put(&mut result, "unlocked_until", Value::int(state.relock_time));
    }
    put(
        &mut result,
        "private_keys_enabled",
        Value::bool(!st.is_flag_set(WalletFlags::DISABLE_PRIVATE_KEYS)),
    );
    put(&mut result, "avoid_reuse", has(WalletFlags::AVOID_REUSE));
    let scanning = if st.is_scanning() {
        let mut scanning = Value::object();
        let seconds = st.scanning_duration().checked_div(1000).unwrap_or_default();
        put(&mut scanning, "duration", Value::uint(seconds));
        let progress = Value::float(st.scanning_progress()).unwrap_or(Value::int(0));
        put(&mut scanning, "progress", progress);
        scanning
    } else {
        Value::bool(false)
    };
    put(&mut result, "scanning", scanning);
    put(&mut result, "descriptors", has(WalletFlags::DESCRIPTORS));
    put(
        &mut result,
        "external_signer",
        has(WalletFlags::EXTERNAL_SIGNER),
    );
    put(&mut result, "blank", has(WalletFlags::BLANK));
    let birth_time = st.birth_time();
    if birth_time != UNKNOWN_TIME {
        put(&mut result, "birthtime", Value::int(birth_time));
    }
    let mut flags = Value::array();
    for bit in 0..u64::BITS {
        let flag = 1u64 << bit;
        if st.flags() & flag == 0 {
            continue;
        }
        match WalletFlags::new(flag).map(WalletFlags::names).as_deref() {
            Some([name]) => push(&mut flags, Value::str(*name)),
            _ => push(&mut flags, Value::str(format!("unknown_flag_{bit}"))),
        }
    }
    put(&mut result, "flags", flags);
    append_last_processed_block(&mut result, state);
    Ok(result)
}

/// The result of a call that opened a wallet.
pub(super) fn opened(name: &[u8], warnings: &[String]) -> Value {
    let mut result = Value::object();
    put(&mut result, "name", Value::str(name));
    push_warnings(warnings, &mut result);
    result
}

/// The edge sends a call for the wallet the process was started for.
pub(super) fn check_name(request: &Request<'_>, name: &Value) -> Result<(), Fail> {
    if name.get_str_bytes()? != request.process.config.wallet {
        return Err(WalletError::internal("The call is for another wallet").into());
    }
    Ok(())
}

/// `loadwallet` (`core:src/wallet/rpc/wallet.cpp:222-283`).
pub(super) fn load_wallet(request: &Request<'_>) -> Outcome {
    check_name(request, request.param(0))?;
    let load_on_startup = optional_flag(request.param(1))?;
    if request.process.wallet().is_some() {
        let mut message = b"Wallet \"".to_vec();
        message.extend_from_slice(&request.process.config.wallet);
        message.extend_from_slice(b"\" is already loaded.");
        return Err(error(RpcErrorCode::WalletAlreadyLoaded, message));
    }
    let mut warnings = Vec::new();
    let wallet = request
        .process
        .load(load_on_startup, &mut warnings)
        .map_err(handle_wallet_error)?;
    Ok(opened(&wallet.name, &warnings))
}

/// `setwalletflag` (`core:src/wallet/rpc/wallet.cpp:287-351`).
pub(super) fn set_wallet_flag(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    let name = text(request.param(0))?;
    let value = flag(request.param(1), true)?;
    let invalid = |text: String| error(RpcErrorCode::InvalidParameter, text);
    let flag = flag_by_name(name).ok_or_else(|| invalid(format!("Unknown wallet flag: {name}")))?;
    if flag & MUTABLE_WALLET_FLAGS == 0 {
        return Err(invalid(format!("Wallet flag is immutable: {name}")));
    }
    if wallet.is_flag_set(flag) == value {
        return Err(invalid(format!(
            "Wallet flag is already set to {value}: {name}"
        )));
    }
    let mut result = Value::object();
    put(&mut result, "flag_name", Value::str(name));
    put(&mut result, "flag_state", Value::bool(value));
    wallet.lock_and(|st, _| {
        let mut batch = st.batch()?;
        if value {
            st.set_flag(&mut batch, flag)
        } else {
            st.unset_flag(&mut batch, flag)
        }
    })?;
    if value && flag == WalletFlags::AVOID_REUSE {
        put(&mut result, "warnings", Value::str(AVOID_REUSE_CAVEAT));
    }
    Ok(result)
}

/// `createwallet` (`core:src/wallet/rpc/wallet.cpp:355-439`). There is no external signer.
pub(super) fn create_wallet(request: &Request<'_>) -> Outcome {
    check_name(request, request.param(0))?;
    let mut flags = 0;
    if flag(request.param(1), false)? {
        flags |= WalletFlags::DISABLE_PRIVATE_KEYS;
    }
    if flag(request.param(2), false)? {
        flags |= WalletFlags::BLANK;
    }
    let mut warnings = Vec::new();
    let mut given = passphrase(&Value::str(""))?;
    if !request.param(3).is_null() {
        given = passphrase(request.param(3))?;
        if given.expose().is_empty() {
            warnings
                .push("Empty string given as passphrase, wallet will not be encrypted.".to_owned());
        }
    }
    if flag(request.param(4), false)? {
        flags |= WalletFlags::AVOID_REUSE;
    }
    flags |= WalletFlags::DESCRIPTORS;
    let refused = |text: &str| error(RpcErrorCode::WalletError, text);
    if !flag(request.param(5), true)? {
        return Err(refused(
            "descriptors argument must be set to \"true\"; it is no longer possible to create a legacy wallet.",
        ));
    }
    if flag(request.param(7), false)? {
        flags |= WalletFlags::EXTERNAL_SIGNER;
    }
    let load_on_startup = optional_flag(request.param(6))?;
    let options = CreateOptions {
        flags,
        passphrase: given,
    };
    let wallet = request
        .process
        .create(&options, load_on_startup, &mut warnings)
        .map_err(handle_wallet_error)?;
    Ok(opened(&wallet.name, &warnings))
}

/// `unloadwallet` (`core:src/wallet/rpc/wallet.cpp:443-494`).
pub(super) fn unload_wallet(request: &Request<'_>) -> Outcome {
    let name = unique_wallet_name(request, request.param(0))?;
    let load_on_startup = optional_flag(request.param(1))?;
    let wallet = request
        .process
        .wallet()
        .filter(|wallet| wallet.name == name)
        .ok_or_else(|| {
            error(
                RpcErrorCode::WalletNotFound,
                "Requested wallet does not exist or is not loaded",
            )
        })?;
    let mut reserver = RescanReserver::new(wallet.shared());
    if !reserver.reserve(false) {
        return Err(error(
            RpcErrorCode::WalletError,
            "Wallet is currently rescanning. Abort existing rescan or wait.",
        ));
    }
    drop(wallet);
    let mut warnings = Vec::new();
    if !request.process.unload(load_on_startup, &mut warnings) {
        return Err(error(
            RpcErrorCode::MiscError,
            "Requested wallet already unloaded",
        ));
    }
    let mut result = Value::object();
    push_warnings(&warnings, &mut result);
    Ok(result)
}

/// `simulaterawtransaction` (`core:src/wallet/rpc/wallet.cpp:498-589`).
pub(super) fn simulate_raw_transaction(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    let guard = wallet.lock();
    let (st, state) = (&guard.storage, &guard.state);
    let invalid = |text: &str| error(RpcErrorCode::InvalidParameter, text);

    let mut change: i64 = 0;
    // What the transactions before made, and what of it is the wallet's.
    let mut new_outputs: BTreeMap<OutPoint, i64> = BTreeMap::new();
    let mut spent: BTreeSet<OutPoint> = BTreeSet::new();
    for hex in request.param(0).get_array()?.get_values()? {
        let transaction = decode_hex_tx(text(hex)?, true, true).ok_or_else(|| {
            error(
                RpcErrorCode::DeserializationError,
                "Transaction hex string decoding failure.",
            )
        })?;
        let coins = find_coins(st, &transaction)?;
        for input in &transaction.inputs {
            let prevout = input.prevout;
            if spent.contains(&prevout) {
                return Err(invalid(
                    "Transaction(s) are spending the same output more than once",
                ));
            }
            match new_outputs.remove(&prevout) {
                Some(value) => change = change.saturating_sub(value),
                None if coins.contains_key(&prevout) => {
                    change = change.saturating_sub(state.debit_of(&prevout));
                }
                None => {
                    return Err(invalid(
                        "One or more transaction inputs are missing or have been spent already",
                    ));
                }
            }
            spent.insert(prevout);
        }
        let txid = transaction.txid();
        for (index, output) in (0u32..).zip(&transaction.outputs) {
            let value = if st.is_mine(&output.script_pub_key) {
                output.value
            } else {
                0
            };
            new_outputs.insert(OutPoint { txid, index }, value);
            change = change.saturating_add(value);
        }
    }
    let mut result = Value::object();
    put(&mut result, "balance_change", value_from_amount(change));
    Ok(result)
}

/// The public text of a descriptor of the wallet. Core checks that there is one.
fn public_descriptor(
    st: &dyn rbw_spkm::WalletStorage,
    manager: &rbw_spkm::DescriptorScriptPubKeyMan,
) -> Result<SecretString, WalletError> {
    manager
        .get_descriptor_string(st, false)
        .ok_or(WalletError::Internal("A descriptor has no text"))
}

/// `gethdkeys` (`core:src/wallet/rpc/wallet.cpp:653-739`).
pub(super) fn get_hd_keys(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    let guard = wallet.lock();
    let (st, state) = (&guard.storage, &guard.state);
    let options = request.param(0);
    let option = |name: &str| -> Result<bool, Fail> {
        Ok(options.exists(name) && options.find_value(name).get_bool()?)
    };
    let active_only = option("active_only")?;
    let private = option("private")?;
    if private {
        ensure_unlocked(st)?;
    }
    let filter = if active_only {
        HdKeyFilter::Active
    } else {
        HdKeyFilter::All
    };
    let mut response = Value::array();
    for (xpub, managers) in state.hd_pub_keys(st, filter)? {
        let id = xpub.pub_key.id();
        let mut descriptors = BTreeSet::new();
        let mut ext_key = None;
        for manager in managers {
            descriptors.insert((
                public_descriptor(st, &manager)?.expose().to_owned(),
                state.is_active_script_pub_key_man(&manager.get_id()),
                manager.has_priv_key(&id),
            ));
            if private && let Some(key) = manager.get_key(st, &id) {
                ext_key = Some(ExtKey::from_ext_pub_key(&xpub, key));
            }
        }
        let has_private = descriptors.iter().any(|(_, _, has)| *has);
        let mut list = Value::array();
        for (text, active, _) in descriptors {
            let mut one = Value::object();
            put(&mut one, "desc", Value::str(text));
            put(&mut one, "active", Value::bool(active));
            push(&mut list, one);
        }
        let mut info = Value::object();
        put(&mut info, "xpub", encode_xpub(st, &xpub)?);
        put(&mut info, "has_private", Value::bool(has_private));
        if private && has_private {
            let key = ext_key.ok_or(WalletError::Internal("A private key could not be read"))?;
            let text = key_io::encode_ext_key(&key, st.params);
            put(&mut info, "xprv", Value::str(text.expose()));
        }
        put(&mut info, "descriptors", list);
        push(&mut response, info);
    }
    Ok(response)
}

fn encode_xpub(
    st: &crate::wallet::Storage,
    xpub: &rbw_keys::ExtPubKey,
) -> Result<Value, WalletError> {
    key_io::encode_ext_pub_key(xpub, st.params)
        .map(|text| Value::str(text.expose()))
        .ok_or(WalletError::Internal("An extended public key is not valid"))
}

/// `createwalletdescriptor` (`core:src/wallet/rpc/wallet.cpp:741-836`).
pub(super) fn create_wallet_descriptor(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    let invalid = |text: &str| error(RpcErrorCode::InvalidAddressOrKey, text);
    let output_type = output_type(request.param(0))?;
    let options = request.param(1);
    let internals = match optional_flag(options.find_value("internal"))? {
        None => vec![false, true],
        Some(internal) => vec![internal],
    };
    let hd_key = options.find_value("hdkey");

    let mut guard = wallet.lock();
    let (st, state) = guard.split();
    ensure_unlocked(st)?;
    let xpub = if hd_key.is_null() {
        let active = state.hd_pub_keys(st, HdKeyFilter::Active)?;
        match <[_; 1]>::try_from(active) {
            Ok([(xpub, _)]) => xpub,
            Err(_) => {
                return Err(invalid(
                    "Unable to determine which HD key to use from active descriptors. Please specify with 'hdkey'",
                ));
            }
        }
    } else {
        key_io::decode_ext_pub_key(text(hd_key)?, st.params)
            .ok_or_else(|| invalid("Unable to parse HD key. Please provide a valid xpub"))?
    };
    let Some(ext_key) = state.ext_key(st, &xpub)? else {
        let text = encode_xpub(st, &xpub)?;
        return Err(invalid(&format!(
            "Private key for {} is not known",
            text.get_str()?
        )));
    };

    let mut made = Vec::new();
    let mut batch = st.batch()?;
    for internal in internals {
        let descriptor = generate_wallet_descriptor(&xpub, output_type, internal, 0, st.params)
            .ok_or(WalletError::Internal("There is no such descriptor"))?;
        if state.descriptor_script_pub_key_man(&descriptor).is_none() {
            made.push(state.setup_descriptor_script_pub_key_man(
                st,
                &mut batch,
                &ext_key,
                output_type,
                internal,
            )?);
        }
    }
    if made.is_empty() {
        return Err(error(
            RpcErrorCode::WalletError,
            "Descriptor already exists",
        ));
    }
    let mut texts = Vec::new();
    for manager in &made {
        texts.push(public_descriptor(st, manager)?.expose().to_owned());
    }
    let mut result = Value::object();
    put(&mut result, "descs", strings(texts));
    Ok(result)
}

/// `addhdkey` (`core:src/wallet/rpc/wallet.cpp:838-912`).
pub(super) fn add_hd_key(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    if wallet.is_flag_set(WalletFlags::DISABLE_PRIVATE_KEYS) {
        return Err(error(
            RpcErrorCode::WalletError,
            "addhdkey is not available for wallets without private keys",
        ));
    }
    let mut guard = wallet.lock();
    let (st, state) = guard.split();
    ensure_unlocked(st)?;
    let hd_key = if request.param(0).is_null() {
        new_master_key(st)?
    } else {
        let given = text(request.param(0))?;
        key_io::decode_ext_key(given, st.params).ok_or_else(|| {
            error(
                RpcErrorCode::InvalidAddressOrKey,
                if key_io::decode_ext_pub_key(given, st.params).is_some() {
                    "Extended public key (xpub) provided, but extended private key (xprv) is required"
                } else {
                    "Could not parse HD key"
                },
            )
        })?
    };

    let encoded = key_io::encode_ext_key(&hd_key, st.params);
    let room = encoded.expose().len().saturating_add("unused()".len());
    let mut unused = Zeroizing::new(String::with_capacity(room));
    for part in ["unused(", encoded.expose(), ")"] {
        unused.push_str(part);
    }
    let mut keys = FlatSigningProvider::new();
    let descriptor = parse(&unused, st.params, &mut keys, false)
        .ok()
        .and_then(|parsed| parsed.into_iter().next())
        .ok_or(WalletError::Internal("An unused() could not be parsed"))?;
    let now = u64::try_from(st.host.time()).unwrap_or_default();
    let descriptor = WalletDescriptor::new(Arc::new(descriptor), now, 0, 0, 0);
    let refused = |text: &str| error(RpcErrorCode::WalletError, text);
    if state.descriptor_script_pub_key_man(&descriptor).is_some() {
        return Err(refused("HD key already exists"));
    }
    let manager = state
        .add_wallet_descriptor(st, &descriptor, &keys, b"", false)?
        .map_err(|text| refused(&text))?;

    let mut pub_keys = BTreeSet::new();
    let mut xpubs = ExtPubKeySet::default();
    let added = manager.get_wallet_descriptor();
    added.descriptor().pub_keys(&mut pub_keys, &mut xpubs);
    let ([xpub], true) = (xpubs.as_slice(), pub_keys.is_empty()) else {
        return Err(WalletError::Internal("An unused() has one extended key").into());
    };
    let mut response = Value::object();
    put(&mut response, "xpub", encode_xpub(st, xpub)?);
    Ok(response)
}

/// `exportwatchonlywallet` (`core:src/wallet/rpc/wallet.cpp:914-955`). A path that is not absolute is one in the process's folder.
pub(super) fn export_watch_only_wallet(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    let destination = request.param(0).get_str_bytes()?;
    let file = &request.process.config.file;
    let settings = Settings {
        network: file.network,
        client_name: file.client_name.clone(),
        log: wallet.log.clone(),
    };
    // The launcher made the destination for the process (`spec/06-security.md` SE-053).
    let path = Path::new(OsStr::from_bytes(destination));
    wallet
        .export_watch_only(path, request.handed(), settings)?
        .map_err(|text| error(RpcErrorCode::WalletError, text))?;
    let mut out = Value::object();
    put(&mut out, "exported_file", Value::str(destination.to_vec()));
    Ok(out)
}

/// `derivehdkey` (`core:src/wallet/rpc/wallet.cpp:957-1073`).
pub(super) fn derive_hd_key(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    if wallet.is_flag_set(WalletFlags::DISABLE_PRIVATE_KEYS) {
        return Err(error(
            RpcErrorCode::WalletError,
            "derivehdkey is not available for watch-only wallets",
        ));
    }
    let parameter = |text: &str| error(RpcErrorCode::InvalidParameter, text);
    let invalid = |text: &str| error(RpcErrorCode::InvalidAddressOrKey, text);
    let path = parse_hd_keypath(text(request.param(0))?)
        .ok_or_else(|| parameter("Invalid BIP32 keypath"))?;
    let options = request.param(1);
    let private = options.exists("private") && options.find_value("private").get_bool()?;
    let hd_key = options.find_value("hdkey");
    if !has_hardened_derivation(&path) {
        return Err(parameter(
            "Derivation path requires at least one hardened step",
        ));
    }

    let guard = wallet.lock();
    let (st, state) = (&guard.storage, &guard.state);
    ensure_unlocked(st)?;
    let keys_of = |filter| state.hd_pub_keys(st, filter);
    let xpub = if hd_key.is_null() {
        let mut found = keys_of(HdKeyFilter::UnusedKey)?;
        let mut undetermined =
            "Unable to determine which HD key to use. Please specify with 'hdkey'";
        if found.is_empty() {
            found = keys_of(HdKeyFilter::Active)?;
            undetermined = "Unable to determine which HD key to use from active descriptors. Please specify with 'hdkey'";
        }
        if found.is_empty() {
            return Err(invalid("No active or unused(KEY) descriptor found"));
        }
        let [(xpub, _)] = <[_; 1]>::try_from(found).map_err(|_| invalid(undetermined))?;
        xpub
    } else {
        let xpub = key_io::decode_ext_pub_key(text(hd_key)?, st.params)
            .ok_or_else(|| invalid("Unable to parse HD key. Please provide a valid xpub"))?;
        // Not of a descriptor that was used and is not active.
        let mut candidates = keys_of(HdKeyFilter::UnusedKey)?;
        candidates.extend(keys_of(HdKeyFilter::Active)?);
        if !candidates
            .iter()
            .any(|(other, _)| other.compare(&xpub).is_eq())
        {
            return Err(invalid(
                "HD key is not used by an active or unused(KEY) descriptor",
            ));
        }
        xpub
    };
    let Some(ext_key) = state.ext_key(st, &xpub)? else {
        let text = encode_xpub(st, &xpub)?;
        return Err(invalid(&format!(
            "Private key for {} is not known",
            text.get_str()?
        )));
    };
    let (child, origin) = derive_ext_key(&ext_key, &path)
        .ok_or_else(|| parameter("Unable to derive HD key at the requested path"))?;

    let mut result = Value::object();
    let text = format!(
        "[{}{}]",
        hex_str(&origin.fingerprint),
        format_hd_keypath(&origin.path, false)
    );
    put(&mut result, "origin", Value::str(text));
    put(&mut result, "xpub", encode_xpub(st, &child.neuter())?);
    if private {
        let text = key_io::encode_ext_key(&child, st.params);
        put(&mut result, "xprv", Value::str(text.expose()));
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_by_name() {
        assert_eq!(flag_by_name("avoid_reuse"), Some(WalletFlags::AVOID_REUSE));
        assert_eq!(flag_by_name("blank"), Some(WalletFlags::BLANK));
        assert_eq!(
            flag_by_name("descriptor_wallet"),
            Some(WalletFlags::DESCRIPTORS)
        );
        assert_eq!(flag_by_name("nothing"), None);
        assert_eq!(flag_by_name(""), None);
    }
}
