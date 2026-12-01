//! `generatetodescriptor` and `generateblock` (`core:src/rpc/mining.cpp`), as far as they are about a descriptor. The
//! node makes the blocks. It is asked by the edge with what the functions here answer: the positional parameters of
//! the call, with the script of the descriptor in the descriptor's place (`spec/04-chain-sync.md` CS-084).

use rbw_chainlink::ChainSource;
use rbw_coreutil::hex_str;
use rbw_descriptor::{FlatSigningProvider, ParseError, parse};
use rbw_json::Value;
use rbw_keys::destination::script_for_destination;
use rbw_keys::key_io::decode_destination;
use rbw_keys::{AddressParams, Script};
use rbw_rpc_model::{RpcError, RpcErrorCode};
use rbw_rpc_util::{descriptor_error, get_error, type_error};

use crate::rpc::{Util, text};

fn invalid_address_or_key(message: &str) -> RpcError {
    RpcError::new(RpcErrorCode::InvalidAddressOrKey, message)
}

/// `getScriptFromDescriptor` (`core:src/rpc/mining.cpp:215-248`). The inner error is that of the parser, which the two
/// callers answer differently.
fn script_from_descriptor(
    descriptor: &str,
    params: &'static AddressParams,
) -> Result<Result<Script, ParseError>, RpcError> {
    let refused = |message: &str| Err(RpcError::new(RpcErrorCode::InvalidParameter, message));
    let mut keys = FlatSigningProvider::new();
    let descriptors = match parse(descriptor, params, &mut keys, false) {
        Ok(descriptors) => descriptors,
        Err(error) => return Ok(Err(error)),
    };
    let [descriptor] = descriptors.as_slice() else {
        return refused("Multipath descriptor not accepted");
    };
    if descriptor.is_range() {
        return refused(
            "Ranged descriptor not accepted. Maybe pass through deriveaddresses first?",
        );
    }
    let mut known = FlatSigningProvider::new();
    let mut scripts = descriptor
        .expand(0, &keys, &mut known, None)
        .ok_or_else(|| invalid_address_or_key("Cannot derive script without private keys"))?;
    // `combo()` has two or four: with four the third is P2WPKH, with two the second is P2PKH.
    let chosen = match scripts.len() {
        1 => 0,
        4 => 2,
        _ => 1,
    };
    if chosen < scripts.len() {
        Ok(Ok(scripts.swap_remove(chosen)))
    } else {
        // `unused()`. Core's check of the number fails, which is answered with a place in its source.
        Err(RpcError::new(
            RpcErrorCode::MiscError,
            "Internal bug detected: the descriptor has no script",
        ))
    }
}

/// `params` with a script in the place of the parameter at `index`. What is not given stays away; a method's preparation
/// puts a null there.
fn with_script(params: &Value, index: usize, script: &Script) -> Result<Value, RpcError> {
    let values = params.values();
    let given = values
        .iter()
        .rposition(|value| !value.is_null())
        .map_or(0, |last| last + 1);
    let raw = format!("raw({})", hex_str(script.as_bytes()));
    let mut out = Value::array();
    for (at, value) in values.iter().take(given).enumerate() {
        let value = if at == index {
            Value::str(raw.as_str())
        } else {
            value.clone()
        };
        out.push(value).map_err(type_error)?;
    }
    Ok(out)
}

impl<C: ChainSource> Util<C> {
    /// `generatetodescriptor` (`core:src/rpc/mining.cpp:268-283`) to the point where the blocks are made.
    pub(crate) fn generate_to_descriptor(&self, params: &Value) -> Result<Value, RpcError> {
        params.at(0).get_int::<i32>().map_err(get_error)?;
        if !params.at(2).is_null() {
            params.at(2).get_int::<u64>().map_err(get_error)?;
        }
        let script = script_from_descriptor(text(params, 1)?, self.params())?
            .map_err(|error| descriptor_error(&error))?;
        with_script(params, 1, &script)
    }

    /// `generateblock` (`core:src/rpc/mining.cpp:363-376`) to the point where the transactions are looked at.
    pub(crate) fn generate_block(&self, params: &Value) -> Result<Value, RpcError> {
        let output = text(params, 0)?;
        let script = match script_from_descriptor(output, self.params())? {
            Ok(script) => script,
            // It may be a descriptor; it is no address.
            Err(error @ ParseError::Miniscript) => return Err(descriptor_error(&error)),
            Err(ParseError::Invalid(_)) => {
                let destination = decode_destination(output, self.params())
                    .map_err(|_| invalid_address_or_key("Error: Invalid address or descriptor"))?;
                script_for_destination(&destination)
            }
        };
        with_script(params, 0, &script)
    }
}
