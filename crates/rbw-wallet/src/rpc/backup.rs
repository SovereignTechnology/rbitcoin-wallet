//! `core:src/wallet/rpc/backup.cpp`.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use rbw_descriptor::{Descriptor, FlatSigningProvider, parse};
use rbw_json::Value;
use rbw_keys::transaction::decode_hex_tx;
use rbw_keys::{KeyId, PubKey, Txid};
use rbw_rpc_model::{RpcError, RpcErrorCode};
use rbw_rpc_util::{
    MerkleBlock, descriptor_error, parse_descriptor_range, parse_hash, parse_hex, put,
};
use rbw_spkm::{ScriptPubKeyMan, WalletDescriptor};
use rbw_walletdb::Handed;
use rbw_walletdb::flags::WalletFlags;
use rbw_walletdb::rails::Backup;
use rbw_walletdb::wallet_tx::{BlockHash, TxState};

use super::util::{
    ensure_unlocked, flag, handle_wallet_error, label_from_value, optional_flag, push,
    push_warnings, text,
};
use super::wallet::{check_name, opened};
use super::{Fail, Outcome, Request, error};
use crate::chain::{TIMESTAMP_WINDOW, TxBroadcast};
use crate::error::WalletError;
use crate::transaction::BlockTime;
use crate::wallet::scan::{RescanReserver, rescan_from_time};
use crate::wallet::{State, Storage};

/// `importprunedfunds` (`core:src/wallet/rpc/backup.cpp:40-93`). Core does not look whether the transaction was written.
pub(super) fn import_pruned_funds(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    let transaction = decode_hex_tx(text(request.param(0))?, false, true).ok_or_else(|| {
        error(
            RpcErrorCode::DeserializationError,
            "TX decode failed. Make sure the tx has at least one input.",
        )
    })?;
    let proof = request.param(1).get_str_bytes().unwrap_or_default();
    let proof = parse_hex(proof, "proof")?;
    // What a stream throws.
    let proof = MerkleBlock::from_bytes(&proof)
        .map_err(|failure| error(RpcErrorCode::MiscError, failure.text()))?;
    let missing = |text: &str| error(RpcErrorCode::InvalidAddressOrKey, text);
    let (root, matches) = proof.tree().extract_matches();
    if root != proof.merkle_root() {
        return Err(missing("Something wrong with merkleblock"));
    }

    let mut guard = wallet.lock();
    let (st, state) = guard.split();
    let block = BlockHash(proof.hash());
    let found = st
        .chain
        .find_ancestor_by_hash(&state.last_block_hash(), &block)?
        .ok_or_else(|| missing("Block not found in chain"))?;
    let txid = transaction.txid();
    let (position, _) = matches
        .iter()
        .find(|(_, found)| *found == txid)
        .ok_or_else(|| missing("Transaction given doesn't exist in proof"))?;
    // At most 16665: a tree of more transactions has no matches.
    let position = i32::try_from(*position)
        .map_err(|_| WalletError::Internal("A block has too many transactions"))?;
    if !st.is_mine_tx(&transaction) {
        return Err(missing(
            "No addresses in wallet correspond to included transaction",
        ));
    }
    let confirmed = TxState::Confirmed {
        block,
        height: found.height,
        position,
    };
    let time = Some(BlockTime::New(found.time));
    state.add_to_wallet(st, &transaction, confirmed, None, time)?;
    Ok(Value::NULL)
}

/// `removeprunedfunds` (`core:src/wallet/rpc/backup.cpp:95-131`).
pub(super) fn remove_pruned_funds(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    if !request.process.deprecated("removeprunedfunds") {
        return Err(error(
            RpcErrorCode::MethodDeprecated,
            "DEPRECATION WARNING: This feature will be removed in the next major release. Start bitcoind with the `-deprecatedrpc=removeprunedfunds` option in order to use this.",
        ));
    }
    let mut guard = wallet.lock();
    let (st, state) = guard.split();
    let txid = Txid(parse_hash(request.param(0), "txid")?);
    state
        .remove_txs(st, &[txid])?
        .map_err(|text| refused(&text))?;
    Ok(Value::NULL)
}

/// `restorewallet` (`core:src/wallet/rpc/backup.cpp:625-650`). The launcher opened the backup for the process
/// (`spec/06-security.md` SE-053); a path that is not absolute is the launcher's working directory's, as it is Core's.
pub(super) fn restore_wallet(request: &Request<'_>) -> Outcome {
    let backup = request.param(1).get_str_bytes()?;
    let path = Path::new(OsStr::from_bytes(backup));
    check_name(request, request.param(0))?;
    let backup = Backup {
        path,
        handed: request.handed(),
    };
    let load_on_startup = optional_flag(request.param(2))?;
    let mut warnings = vec![
        "This wallet was restored from the backup file given to this call; its keys are whatever that file holds. Restore only a backup you made or trust completely"
            .to_owned(),
    ];
    let wallet = request
        .process
        .restore(backup, load_on_startup, &mut warnings)
        .map_err(handle_wallet_error)?;
    wallet.wallet_log("restorewallet: the wallet was restored from a caller-supplied backup file");
    Ok(opened(&wallet.name, &warnings))
}

/// `GetImportTimestamp` (`core:src/wallet/rpc/backup.cpp:133-145`).
fn import_timestamp(data: &Value, now: i64) -> Result<i64, Fail> {
    let wrong = |text: String| error(RpcErrorCode::TypeError, text);
    if !data.exists("timestamp") {
        return Err(wrong("Missing required timestamp field for key".to_owned()));
    }
    let timestamp = data.find_value("timestamp");
    if timestamp.is_num() {
        return Ok(timestamp.get_int::<i64>()?);
    }
    if timestamp.is_str() && timestamp.get_str_bytes()? == b"now" {
        return Ok(now);
    }
    Err(wrong(format!(
        "Expected number or \"now\" timestamp value for key. got type {}",
        timestamp.vtype().name()
    )))
}

fn refused(text: &str) -> Fail {
    error(RpcErrorCode::WalletError, text)
}

fn invalid(text: &str) -> Fail {
    error(RpcErrorCode::InvalidParameter, text)
}

/// The text of a descriptor that a caller gave. It goes back to nobody else.
fn descriptor_text(data: &Value) -> Result<&str, Fail> {
    Ok(data.find_value("desc").get_str()?)
}

/// What a descriptor is imported with.
struct Import<'a> {
    text: &'a str,
    active: bool,
    label: &'a [u8],
    timestamp: i64,
    /// Start, end and next index.
    range: (i64, i64, i64),
    keys: FlatSigningProvider,
}

/// A position as a descriptor holds it. Core's conversion wraps.
fn position(value: i64) -> Result<i32, WalletError> {
    i32::try_from(value).map_err(|_| WalletError::Internal("A range of a descriptor is too large"))
}

/// The body of `ProcessDescriptorImport` (`core:src/wallet/rpc/backup.cpp:147-314`).
fn import(
    st: &Storage,
    state: &mut State,
    data: &Value,
    timestamp: i64,
    warnings: &mut Vec<String>,
) -> Result<(), Fail> {
    if !data.exists("desc") {
        return Err(invalid("Descriptor not found."));
    }
    let text = descriptor_text(data)?;
    let active = data.exists("active") && data.find_value("active").get_bool()?;
    let label = label_from_value(data.find_value("label"))?;

    let mut keys = FlatSigningProvider::new();
    let parsed =
        parse(text, st.params, &mut keys, true).map_err(|error| descriptor_error(&error))?;
    let first = parsed
        .first()
        .ok_or(WalletError::Internal("A descriptor was parsed to none"))?;
    let mut internal = None;
    if data.exists("internal") {
        if parsed.len() > 1 {
            return Err(error(
                RpcErrorCode::InvalidAddressOrKey,
                "Cannot have multipath descriptor while also specifying 'internal'",
            ));
        }
        internal = Some(data.find_value("internal").get_bool()?);
    }

    // An imported descriptor that carries private keys hands the funds to whoever sees it. Say so in the wallet's
    // log; the caller may log the descriptor, and we never log it ourselves. The reply carries no warning: Core's
    // functional tests assert that `importdescriptors` reports none for a private descriptor.
    if !keys.keys.is_empty() {
        st.wallet_log(
            "importdescriptors: a descriptor with private keys was imported; its holder can spend the wallet's funds",
        );
    }

    let ranged = first.is_range();
    let mut range = (0, 1, 0);
    if !ranged && data.exists("range") {
        return Err(invalid(
            "Range should not be specified for an un-ranged descriptor",
        ));
    }
    if ranged {
        let (start, end) = if data.exists("range") {
            let (low, high) = parse_descriptor_range(data.find_value("range"))?;
            (i64::from(low), i64::from(high).saturating_add(1))
        } else {
            warnings.push("Range not given, using default keypool range".to_owned());
            (0, st.args.keypool_size)
        };
        range = (start, end, start);
        if data.exists("next_index") {
            let next = data.find_value("next_index").get_int::<i64>()?;
            if next < start || next >= end {
                return Err(invalid("next_index is out of range"));
            }
            range.2 = next;
        }
    }
    if active && !ranged {
        return Err(invalid("Active descriptors must be ranged"));
    }
    if data.exists("label") {
        if parsed.len() > 1 {
            return Err(invalid("Multipath descriptors should not have a label"));
        }
        if ranged {
            return Err(invalid("Ranged descriptors should not have a label"));
        }
        if internal == Some(true) {
            return Err(invalid("Internal addresses should not have a label"));
        }
    }
    if active && !first.is_single_type() {
        return Err(refused("Combo descriptors cannot be set to active"));
    }
    if st.is_flag_set(WalletFlags::DISABLE_PRIVATE_KEYS) && !keys.keys.is_empty() {
        return Err(refused(
            "Cannot import private keys to a wallet with private keys disabled",
        ));
    }

    // Each path is stored as a descriptor of its own, and has to be one that the next load takes. Ours: Core stores what its
    // load then refuses (`spec/03a` WK-311).
    for (index, descriptor) in parsed.iter().enumerate() {
        if WalletDescriptor::check_text(descriptor, st.params).is_err() {
            return Err(error(
                RpcErrorCode::InvalidAddressOrKey,
                format!(
                    "Path {} of {} of the descriptor is no valid descriptor of its own, for example because a key is there twice",
                    index.saturating_add(1),
                    parsed.len()
                ),
            ));
        }
    }

    let import = Import {
        text,
        active,
        label,
        timestamp,
        range,
        keys,
    };
    let count = parsed.len();
    for (index, descriptor) in parsed.into_iter().enumerate() {
        let internal = match count {
            2 => index == 1,
            _ => internal == Some(true),
        };
        import_one(st, state, descriptor, &import, internal, warnings)?;
    }
    Ok(())
}

/// One descriptor of a text.
fn import_one(
    st: &Storage,
    state: &mut State,
    descriptor: Descriptor,
    import: &Import<'_>,
    internal: bool,
    warnings: &mut Vec<String>,
) -> Result<(), Fail> {
    let keys = &import.keys;
    descriptor
        .expand(0, keys, &mut FlatSigningProvider::new(), None)
        .ok_or_else(|| {
            refused("Cannot expand descriptor. Probably because of hardened derivations without private keys provided")
        })?;
    warnings.extend(descriptor.warnings());
    let no_private_keys = st.is_flag_set(WalletFlags::DISABLE_PRIVATE_KEYS);
    if !no_private_keys {
        if keys.keys.is_empty() {
            return Err(refused(
                "Cannot import descriptor without private keys to a wallet with private keys enabled",
            ));
        }
        if !descriptor.have_private_keys(keys) {
            warnings.push(
                "Not all private keys provided. Some wallet functionality may return unexpected errors"
                    .to_owned(),
            );
        }
    }
    if !descriptor.has_scripts() {
        if no_private_keys {
            return Err(refused(
                "Cannot import unused() to wallet without private keys enabled",
            ));
        }
        if state.key(st, &only_key(&descriptor)?)?.is_some() {
            return Err(refused(
                "Cannot import an unused() descriptor when its private key is already in the wallet",
            ));
        }
    }
    let output_type = descriptor.output_type();
    let creation_time = u64::try_from(import.timestamp)
        .map_err(|_| WalletError::Internal("A time is before 1970"))?;
    let (start, end, next) = import.range;
    let descriptor = WalletDescriptor::new(
        descriptor.into(),
        creation_time,
        position(start)?,
        position(end)?,
        position(next)?,
    );
    let manager = state
        .add_wallet_descriptor(st, &descriptor, keys, import.label, internal)?
        .map_err(|text| {
            refused(&format!(
                "Could not add descriptor '{}': {text}",
                import.text
            ))
        })?;
    match (import.active, output_type) {
        (true, Some(kind)) => {
            state.add_active_script_pub_key_man(st, manager.get_id(), kind, internal)?;
        }
        (true, None) => {
            warnings.push("Unknown output type, cannot set descriptor to active.".to_owned())
        }
        (false, Some(kind)) => {
            state.deactivate_script_pub_key_man(st, manager.get_id(), kind, internal)?;
        }
        (false, None) => {}
    }
    Ok(())
}

/// The key of an `unused()`.
fn only_key(descriptor: &Descriptor) -> Result<KeyId, WalletError> {
    let mut keys = std::collections::BTreeSet::<PubKey>::new();
    let mut ext_keys = rbw_descriptor::ExtPubKeySet::new();
    descriptor.pub_keys(&mut keys, &mut ext_keys);
    keys.extend(ext_keys.as_slice().iter().map(|key| key.pub_key));
    match (keys.pop_first(), keys.is_empty()) {
        (Some(key), true) => Ok(key.id()),
        _ => Err(WalletError::Internal(
            "A descriptor without scripts has one key",
        )),
    }
}

/// `ProcessDescriptorImport` (`core:src/wallet/rpc/backup.cpp:147-314`): what `JSONRPCError` made is the result's, and what the JSON library
/// throws, which has codes that the others here have not, is the caller's.
fn process_descriptor_import(
    st: &Storage,
    state: &mut State,
    data: &Value,
    timestamp: i64,
) -> Result<(Value, bool), Fail> {
    let mut warnings = Vec::new();
    let mut result = Value::object();
    let failure = match import(st, state, data, timestamp, &mut warnings) {
        Ok(()) => None,
        Err(Fail::Rpc(error))
            if !matches!(
                error.code,
                RpcErrorCode::TypeError | RpcErrorCode::MiscError
            ) =>
        {
            Some(error)
        }
        Err(Fail::Wallet(error @ WalletError::PrivateKeysRefused)) => {
            Some(RpcError::new(RpcErrorCode::WalletError, error.to_string()))
        }
        Err(other) => return Err(other),
    };
    put(&mut result, "success", Value::bool(failure.is_none()));
    let success = failure.is_none();
    if let Some(error) = failure {
        put(&mut result, "error", error.to_value());
    }
    push_warnings(&warnings, &mut result);
    Ok((result, success))
}

/// `importdescriptors` (`core:src/wallet/rpc/backup.cpp:316-475`).
pub(super) fn import_descriptors(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    let mut reserver = RescanReserver::new(wallet.shared());
    if !reserver.reserve(true) {
        return Err(refused(
            "Wallet is currently rescanning. Abort existing rescan or wait.",
        ));
    }
    wallet.block_until_synced_to_current_chain()?;
    let _relock = wallet.relock_guard();

    let requests = request.param(0).get_array()?.get_values()?;
    let now;
    let mut lowest;
    let mut rescan = false;
    let mut results = Vec::new();
    let unread;
    {
        let mut guard = wallet.lock();
        let (st, state) = guard.split();
        ensure_unlocked(st)?;
        let tip = st
            .chain
            .find_block(&state.last_block_hash())?
            .ok_or(WalletError::Internal("The last block is not known"))?;
        now = tip.mtp_time;
        lowest = tip.time;
        // Before anything is stored, and for all of it: a process that ends before the old blocks are read leaves them to
        // the next one (`spec/04` CS-012).
        unread = state.unread();
        let earliest = requests
            .iter()
            .map_while(|data| import_timestamp(data, now).ok())
            .fold(lowest, |earliest, timestamp| earliest.min(timestamp.max(1)));
        state.leave_unread(st, earliest)?;
        for data in requests {
            let imported = import_timestamp(data, now).and_then(|timestamp| {
                let timestamp = timestamp.max(1);
                process_descriptor_import(st, state, data, timestamp)
                    .map(|(result, success)| (result, success, timestamp))
            });
            let (result, success, timestamp) = match imported {
                Ok(imported) => imported,
                Err(failure) => {
                    if !rescan {
                        state.set_unread(st, unread);
                    }
                    return Err(failure);
                }
            };
            results.push((result, success));
            lowest = lowest.min(timestamp);
            rescan |= success;
        }
        if !rescan {
            state.set_unread(st, unread.clone());
        }
        state.connect_script_pub_key_man_notifiers(st);
        state.refresh_all_txos(st);
    }

    let mut response = Value::array();
    if rescan {
        let scanned = rescan_from_time(&wallet, lowest, &reserver)?;
        let Some(scanned) = scanned else {
            // Core answers here as if every block had been read.
            let left = wallet.lock_and(|_, state| state.unread().is_some());
            return Err(error(
                RpcErrorCode::MiscError,
                if left {
                    "The descriptors were imported, but the wallet is closing before their old blocks were read. They are read when it is loaded again."
                } else {
                    "The descriptors were imported, but the wallet is closing before their old blocks were read. Use rescanblockchain when it is loaded again."
                },
            ));
        };
        if wallet.is_aborting_rescan() || scanned > lowest {
            // The caller knows, and the file stands where Core's does.
            wallet.lock_and(|st, state| state.set_unread(st, unread));
        }
        wallet.resubmit_wallet_transactions(TxBroadcast::MempoolNoBroadcast, true)?;
        if wallet.is_aborting_rescan() {
            return Err(error(RpcErrorCode::MiscError, "Rescan aborted by user."));
        }
        if scanned > lowest {
            for (data, (result, success)) in requests.iter().zip(results) {
                let timestamp = import_timestamp(data, now)?;
                if scanned <= timestamp || !success {
                    push(&mut response, result);
                    continue;
                }
                let mut failed = Value::object();
                put(&mut failed, "success", Value::bool(false));
                let error = RpcError::new(
                    RpcErrorCode::MiscError,
                    rescan_failed(&wallet, timestamp, scanned)?,
                );
                put(&mut failed, "error", error.to_value());
                push(&mut response, failed);
            }
            return Ok(response);
        }
    }
    for (result, _) in results {
        push(&mut response, result);
    }
    Ok(response)
}

/// The text for a descriptor whose blocks were not all scanned.
fn rescan_failed(
    wallet: &crate::Wallet,
    timestamp: i64,
    scanned: i64,
) -> Result<String, WalletError> {
    let time = scanned.saturating_sub(TIMESTAMP_WINDOW).saturating_sub(1);
    let mut text = format!(
        "Rescan failed for descriptor with timestamp {timestamp}. There was an error reading a block from time {time}, which is after or within {TIMESTAMP_WINDOW} seconds of key creation, and could contain transactions pertaining to the desc. As a result, transactions and coins using this desc may not appear in the wallet."
    );
    text.push_str(if wallet.chain.have_pruned()? {
        " This error could be caused by pruning or data corruption (see bitcoind log for details) and could be dealt with by downloading and rescanning the relevant blocks (see -reindex option and rescanblockchain RPC)."
    } else if wallet.chain.has_assumed_valid_chain()? {
        " This error is likely caused by an in-progress assumeutxo background sync. Check logs or getchainstates RPC for assumeutxo background sync progress and try again later."
    } else {
        " This error could potentially caused by data corruption. If the issue persists you may want to reindex (see -reindex option)."
    });
    Ok(text)
}

/// `listdescriptors` (`core:src/wallet/rpc/backup.cpp:479-558`) with `ExportDescriptors` (`core:src/wallet/export.cpp:18-45`).
pub(super) fn list_descriptors(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    let private = flag(request.param(0), false)?;
    if wallet.is_flag_set(WalletFlags::DISABLE_PRIVATE_KEYS) && private {
        return Err(refused(
            "Can't get private descriptor string for watch-only wallets",
        ));
    }
    let guard = wallet.lock();
    let (st, state) = (&guard.storage, &guard.state);
    if private {
        ensure_unlocked(st)?;
    }
    // By text. Two descriptors of one wallet with the same text would be one.
    let mut sorted: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for manager in state.all_script_pub_key_mans() {
        let text = manager
            .get_descriptor_string(st, private)
            .ok_or_else(|| refused("Can't get descriptor string."))?;
        let descriptor = manager.get_wallet_descriptor();
        let id = manager.get_id();
        let mut entry = Value::object();
        put(&mut entry, "desc", Value::str(text.expose()));
        put(
            &mut entry,
            "timestamp",
            Value::uint(descriptor.creation_time),
        );
        put(
            &mut entry,
            "active",
            Value::bool(state.is_active_script_pub_key_man(&id)),
        );
        if let Some(internal) = state.is_internal_script_pub_key_man(&id) {
            put(&mut entry, "internal", Value::bool(internal));
        }
        if descriptor.descriptor().is_range() {
            let mut range = Value::array();
            push(&mut range, Value::int(descriptor.start().into()));
            let last = descriptor.end().saturating_sub(1);
            push(&mut range, Value::int(last.into()));
            put(&mut entry, "range", range);
            let next = Value::int(descriptor.next().into());
            put(&mut entry, "next", next.clone());
            put(&mut entry, "next_index", next);
        }
        sorted
            .entry(text.expose().to_owned())
            .or_default()
            .push(entry);
    }
    let mut descriptors = Value::array();
    for entry in sorted.into_values().flatten() {
        push(&mut descriptors, entry);
    }
    let mut response = Value::object();
    put(&mut response, "wallet_name", Value::str(st.name.clone()));
    put(&mut response, "descriptors", descriptors);
    Ok(response)
}

/// `backupwallet` (`core:src/wallet/rpc/backup.cpp:562-592`). A path that is not absolute is the launcher's working directory's, as it
/// is Core's.
pub(super) fn backup_wallet(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    match wallet.block_until_synced_to_current_chain() {
        // A node that is away does not stand between a user and the copy of the keys (`spec/04` CS-070).
        Err(WalletError::Chain(_)) => {
            wallet.wallet_log("The node does not answer: the backup may be some blocks behind it");
        }
        other => other?,
    }
    let destination = request.param(0).get_str_bytes()?;
    let destination = Path::new(OsStr::from_bytes(destination));
    // The launcher opened the destination for the process (`spec/06-security.md` SE-053). What it could not open is Core's
    // failure of SQLite's open (`core:src/wallet/sqlite.cpp:359-362`).
    let backed_up = match request.handed() {
        None => wallet.backup(destination)?,
        Some(Handed::File(file)) => wallet.backup_into(file, wallet.copies_dir.as_deref())?,
        Some(Handed::Status(_) | Handed::Open(_)) => false,
    };
    if !backed_up {
        return Err(refused("Error: Wallet backup failed!"));
    }
    Ok(Value::NULL)
}
