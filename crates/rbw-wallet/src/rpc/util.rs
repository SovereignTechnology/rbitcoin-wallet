//! What several RPCs use (`core:src/wallet/rpc/util.cpp`, and parts of `core:src/rpc/util.cpp`).

use rbw_descriptor::{FlatSigningProvider, OutputType};
use rbw_json::{JsonInt, VType, Value};
use rbw_keys::{Destination, Script, SecretBytes, key_io};
use rbw_psbt::PsbtError;
use rbw_rpc_model::RpcErrorCode;
use rbw_rpc_util::put;
use rbw_walletdb::flags::WalletFlags;

use super::{Fail, Request, error};
use crate::error::WalletError;
use crate::wallet::{Failure, State, Status, Storage};

/// A string.
pub(super) fn text(value: &Value) -> Result<&str, Fail> {
    Ok(value.get_str()?)
}

/// A boolean, or the value it has when it is not given.
pub(super) fn flag(value: &Value, default: bool) -> Result<bool, Fail> {
    if value.is_null() {
        return Ok(default);
    }
    Ok(value.get_bool()?)
}

/// A boolean that may be missing.
pub(super) fn optional_flag(value: &Value) -> Result<Option<bool>, Fail> {
    if value.is_null() {
        return Ok(None);
    }
    Ok(Some(value.get_bool()?))
}

/// A number, or the value it has when it is not given.
pub(super) fn number<T: JsonInt>(value: &Value, default: T) -> Result<T, Fail> {
    if value.is_null() {
        return Ok(default);
    }
    Ok(value.get_int::<T>()?)
}

/// A passphrase. Core's copy in the parameters is not wiped either.
pub(super) fn passphrase(value: &Value) -> Result<SecretBytes, Fail> {
    Ok(SecretBytes::new(value.get_str_bytes()?.to_vec()))
}

/// A list of strings.
pub(super) fn strings<T: Into<Vec<u8>>>(items: impl IntoIterator<Item = T>) -> Value {
    let mut array = Value::array();
    for item in items {
        let _ = array.push(Value::str(item));
    }
    array
}

/// Adds to a list.
pub(super) fn push(array: &mut Value, item: Value) {
    let _ = array.push(item);
}

/// A size.
pub(super) fn size(value: usize) -> Value {
    Value::uint(u64::try_from(value).unwrap_or(u64::MAX))
}

/// `PushWarnings` (`core:src/rpc/util.cpp:1407-1417`).
pub(super) fn push_warnings(warnings: &[String], object: &mut Value) {
    if !warnings.is_empty() {
        put(
            object,
            "warnings",
            strings(warnings.iter().map(String::as_str)),
        );
    }
}

/// `RPCTypeCheckObj` (`core:src/rpc/util.cpp:61-86`). `None` is any type. Core goes through the members in the order of their names.
pub(super) fn type_check_object(
    object: &Value,
    expected: &[(&str, Option<VType>)],
    allow_null: bool,
    strict: bool,
) -> Result<(), Fail> {
    let wrong = |text: Vec<u8>| error(RpcErrorCode::TypeError, text);
    let mut sorted = expected.to_vec();
    sorted.sort_unstable_by_key(|(name, _)| *name);
    for (name, expected) in sorted {
        let value = object.find_value(name);
        if !allow_null && value.is_null() {
            return Err(wrong(format!("Missing {name}").into_bytes()));
        }
        let Some(expected) = expected else { continue };
        if value.vtype() != expected && !(allow_null && value.is_null()) {
            let text = format!(
                "JSON value of type {} for field {name} is not of expected type {}",
                value.vtype().name(),
                expected.name()
            );
            return Err(wrong(text.into_bytes()));
        }
    }
    if strict {
        for key in object.get_keys()? {
            if !expected.iter().any(|(name, _)| name.as_bytes() == key) {
                let mut text = b"Unexpected key ".to_vec();
                text.extend_from_slice(key);
                return Err(wrong(text));
            }
        }
    }
    Ok(())
}

/// `GetAvoidReuseFlag` (`core:src/wallet/rpc/util.cpp:22-31`).
pub(super) fn avoid_reuse_flag(st: &Storage, param: &Value) -> Result<bool, Fail> {
    let can = st.is_flag_set(WalletFlags::AVOID_REUSE);
    let avoid = flag(param, can)?;
    if avoid && !can {
        return Err(error(
            RpcErrorCode::WalletError,
            "wallet does not have the \"avoid reuse\" feature enabled",
        ));
    }
    Ok(avoid)
}

/// `EnsureUniqueWalletName` (`core:src/wallet/rpc/util.cpp:33-51`).
pub(super) fn unique_wallet_name<'a>(
    request: &Request<'a>,
    name: &'a Value,
) -> Result<&'a [u8], Fail> {
    let name = if name.is_null() {
        None
    } else {
        Some(name.get_str_bytes()?)
    };
    match (&request.call.wallet, name) {
        (Some(endpoint), Some(name)) if *endpoint != name => Err(error(
            RpcErrorCode::InvalidParameter,
            "The RPC endpoint wallet and the wallet name parameter specify different wallets",
        )),
        (Some(endpoint), _) => Ok(endpoint),
        (None, Some(name)) => Ok(name),
        (None, None) => Err(error(
            RpcErrorCode::InvalidParameter,
            "Either the RPC endpoint wallet or the wallet name parameter must be provided",
        )),
    }
}

/// `EnsureWalletIsUnlocked` (`core:src/wallet/rpc/util.cpp:85-90`).
pub(super) fn ensure_unlocked(st: &Storage) -> Result<(), Fail> {
    if st.is_locked() {
        return Err(error(
            RpcErrorCode::WalletUnlockNeeded,
            "Error: Please enter the wallet passphrase with walletpassphrase first.",
        ));
    }
    Ok(())
}

/// `LabelFromValue` (`core:src/wallet/rpc/util.cpp:101-110`).
pub(super) fn label_from_value(value: &Value) -> Result<&[u8], Fail> {
    if value.is_null() {
        return Ok(b"");
    }
    let label = value.get_str_bytes()?;
    if label == b"*" {
        return Err(error(
            RpcErrorCode::WalletInvalidLabelName,
            "Invalid label name",
        ));
    }
    Ok(label)
}

/// `PushParentDescriptors` (`core:src/wallet/rpc/util.cpp:112-122`).
pub(super) fn push_parent_descriptors(
    st: &Storage,
    state: &State,
    script: &Script,
    entry: &mut Value,
) -> Result<(), Fail> {
    let mut parents = Value::array();
    let nothing = FlatSigningProvider::new();
    for descriptor in state.wallet_descriptors(st, script) {
        let text = descriptor
            .descriptor()
            .to_normalized_string(&nothing, Some(&descriptor.cache))
            .ok_or(WalletError::Internal(
                "A descriptor of the wallet has no normalized string",
            ))?;
        push(&mut parents, Value::str(text.expose()));
    }
    put(entry, "parent_descs", parents);
    Ok(())
}

/// `HandleWalletError` (`core:src/wallet/rpc/util.cpp:124-154`).
pub(super) fn handle_wallet_error(failure: Failure) -> Fail {
    let (status, text) = match failure {
        Failure::Refused { status, text } => (status, text),
        Failure::Wallet(error) => return error.into(),
    };
    let code = match status {
        Status::NotFound | Status::BadFormat | Status::LegacyDisabled => {
            RpcErrorCode::WalletNotFound
        }
        Status::AlreadyLoaded => RpcErrorCode::WalletAlreadyLoaded,
        Status::AlreadyExists => RpcErrorCode::WalletAlreadyExists,
        Status::NewUnnamed | Status::InvalidBackupFile => RpcErrorCode::InvalidParameter,
        Status::Encrypt => RpcErrorCode::WalletEncryptionFailed,
        Status::BadPath | Status::Create | Status::Load | Status::Verify => {
            RpcErrorCode::WalletError
        }
    };
    error(code, text)
}

/// `JSONRPCPSBTError` (`core:src/rpc/util.cpp:384-394`, `:410-413`).
pub(super) fn psbt_error(failure: PsbtError) -> Fail {
    let code = match failure {
        PsbtError::Unsupported => RpcErrorCode::InvalidParameter,
        PsbtError::SighashMismatch => RpcErrorCode::DeserializationError,
        _ => RpcErrorCode::TRANSACTION_ERROR,
    };
    error(code, failure.to_string())
}

/// `AppendLastProcessedBlock` (`core:src/wallet/rpc/util.cpp:156-163`).
pub(super) fn append_last_processed_block(entry: &mut Value, state: &State) {
    let mut block = Value::object();
    put(
        &mut block,
        "hash",
        Value::str(state.last_block_hash().to_string()),
    );
    put(
        &mut block,
        "height",
        Value::int(state.last_block_height().into()),
    );
    put(entry, "lastprocessedblock", block);
}

/// `ParseOutputType` of an argument that was given.
pub(super) fn output_type(value: &Value) -> Result<OutputType, Fail> {
    let name = value.get_str_bytes()?;
    std::str::from_utf8(name)
        .ok()
        .and_then(OutputType::from_name)
        .ok_or_else(|| {
            let mut message = b"Unknown address type '".to_vec();
            message.extend_from_slice(name);
            message.push(b'\'');
            error(RpcErrorCode::InvalidAddressOrKey, message)
        })
}

/// `DecodeDestination` of an argument; another text is an error with this message.
pub(super) fn destination(st: &Storage, value: &Value, message: &str) -> Result<Destination, Fail> {
    key_io::decode_destination(value.get_str_bytes()?, st.params)
        .map_err(|_| error(RpcErrorCode::InvalidAddressOrKey, message))
}

/// `JSONRPCPSBTError` (`core:src/rpc/util.cpp:384-394`, `:410-413`).
pub(super) fn psbt_error(failed: PsbtError) -> Fail {
    let code = match failed {
        PsbtError::Unsupported => RpcErrorCode::InvalidParameter,
        PsbtError::SighashMismatch => RpcErrorCode::DeserializationError,
        _ => RpcErrorCode::TRANSACTION_ERROR,
    };
    error(code, failed.to_string())
}

/// `ParseConfirmTarget` (`core:src/rpc/util.cpp:374-382`).
pub(super) fn confirm_target(value: &Value, most: u32) -> Result<u32, Fail> {
    let target = value.get_int::<i32>()?;
    u32::try_from(target)
        .ok()
        .filter(|target| (1..=most).contains(target))
        .ok_or_else(|| {
            error(
                RpcErrorCode::InvalidParameter,
                format!("Invalid conf_target, must be between 1 and {most}"),
            )
        })
}
