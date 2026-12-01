//! `createmultisig`, `deriveaddresses` and `getdescriptorinfo` (`core:src/rpc/output_script.cpp`).

use rbw_chainlink::ChainSource;
use rbw_coreutil::hex_str;
use rbw_descriptor::{
    Descriptor, FlatSigningProvider, MiniscriptNotBuilt, OutputType, SigningProvider,
    descriptor_checksum, infer_descriptor, parse,
};
use rbw_json::Value;
use rbw_keys::destination::{extract_destination, script_for_destination};
use rbw_keys::key_io::encode_destination;
use rbw_keys::{AddressParams, Destination};
use rbw_rpc_model::{RpcError, RpcErrorCode};
use rbw_rpc_util::{
    add_and_get_multisig_destination, descriptor_error, get_error, hex_to_pub_key,
    parse_descriptor_range, parse_output_type, put, type_error,
};

use crate::rpc::{Util, text};

fn invalid_address_or_key(message: &str) -> RpcError {
    RpcError::new(RpcErrorCode::InvalidAddressOrKey, message)
}

/// The text of a descriptor, as a value of the result.
fn descriptor_text(descriptor: &Descriptor) -> Value {
    Value::str(descriptor.to_string().expose())
}

/// `DeriveAddresses` (`core:src/rpc/output_script.cpp:233-265`): the addresses at the positions `first` to `last`.
fn addresses_at(
    descriptor: &Descriptor,
    (first, last): (u32, u32),
    keys: &dyn SigningProvider,
    params: &AddressParams,
) -> Result<Value, RpcError> {
    let mut addresses = Value::array();
    for position in first..=last {
        let mut known = FlatSigningProvider::new();
        let scripts = descriptor
            .expand(position, keys, &mut known, None)
            .ok_or_else(|| invalid_address_or_key("Cannot derive script without private keys"))?;
        for script in &scripts {
            let (found, destination) = extract_destination(script);
            if found {
                let _ = addresses.push(Value::str(encode_destination(&destination, params)));
            } else if scripts.len() == 1 || !matches!(destination, Destination::PubKey(_)) {
                // `combo()` has a P2PK among others, which is passed over.
                return Err(invalid_address_or_key(
                    "Descriptor does not have a corresponding address",
                ));
            }
        }
    }
    if addresses.is_empty() {
        // For `unused()`, which has no scripts.
        return Err(RpcError::new(
            RpcErrorCode::MiscError,
            "Unexpected empty result",
        ));
    }
    Ok(addresses)
}

impl<C: ChainSource> Util<C> {
    /// `createmultisig` (`core:src/rpc/output_script.cpp:130-171`).
    pub(crate) fn create_multisig(&self, params: &Value) -> Result<Value, RpcError> {
        let required = params.at(0).get_int::<i32>().map_err(get_error)?;
        let keys = params.at(1);
        let mut pub_keys = Vec::with_capacity(keys.len());
        for index in 0..keys.len() {
            pub_keys.push(hex_to_pub_key(
                keys.at(index).get_str().map_err(get_error)?,
            )?);
        }
        let kind = parse_output_type(params.at(2), OutputType::Legacy)?;
        if kind == OutputType::Bech32m {
            return Err(invalid_address_or_key(
                "createmultisig cannot create bech32m multisig addresses",
            ));
        }
        let mut keystore = FlatSigningProvider::new();
        let (destination, script) =
            add_and_get_multisig_destination(required, &pub_keys, kind, &mut keystore)?;
        let descriptor = infer_descriptor(
            &script_for_destination(&destination),
            &keystore,
            self.params(),
        )
        // Not reached: the keystore has every script there is, and the innermost one is a multisig.
        .map_err(|error: MiniscriptNotBuilt| {
            RpcError::new(RpcErrorCode::InternalError, error.to_string())
        })?;
        let mut result = Value::object();
        let address = encode_destination(&destination, self.params());
        put(&mut result, "address", Value::str(address));
        put(
            &mut result,
            "redeemScript",
            Value::str(hex_str(script.as_bytes())),
        );
        put(&mut result, "descriptor", descriptor_text(&descriptor));
        if descriptor.output_type() != Some(kind) {
            let mut warnings = Value::array();
            let _ = warnings.push(Value::str(
                "Unable to make chosen address type, please ensure no uncompressed public keys are present.",
            ));
            put(&mut result, "warnings", warnings);
        }
        Ok(result)
    }

    /// `getdescriptorinfo` (`core:src/rpc/output_script.cpp:204-229`).
    pub(crate) fn get_descriptor_info(&self, params: &Value) -> Result<Value, RpcError> {
        let descriptor = text(params, 0)?;
        let mut keys = FlatSigningProvider::new();
        let descriptors = parse(descriptor, self.params(), &mut keys, false)
            .map_err(|error| descriptor_error(&error))?;
        let first = descriptors
            .first()
            .ok_or_else(|| invalid_address_or_key(""))?;
        let mut result = Value::object();
        put(&mut result, "descriptor", descriptor_text(first));
        if descriptors.len() > 1 {
            let mut expansion = Value::array();
            for descriptor in &descriptors {
                let _ = expansion.push(descriptor_text(descriptor));
            }
            put(&mut result, "multipath_expansion", expansion);
        }
        let checksum = descriptor_checksum(descriptor);
        put(&mut result, "checksum", Value::str(checksum));
        put(&mut result, "isrange", Value::bool(first.is_range()));
        put(&mut result, "issolvable", Value::bool(first.is_solvable()));
        let private = !keys.keys.is_empty();
        put(&mut result, "hasprivatekeys", Value::bool(private));
        Ok(result)
    }

    /// `deriveaddresses` (`core:src/rpc/output_script.cpp:311-350`).
    pub(crate) fn derive_addresses(&self, params: &Value) -> Result<Value, RpcError> {
        let descriptor = text(params, 0)?;
        let given = params.at(1);
        let range = if given.is_null() {
            None
        } else {
            Some(parse_descriptor_range(given)?)
        };
        let mut keys = FlatSigningProvider::new();
        let descriptors = parse(descriptor, self.params(), &mut keys, true)
            .map_err(|error| descriptor_error(&error))?;
        let first = descriptors
            .first()
            .ok_or_else(|| invalid_address_or_key(""))?;
        let error = |message: &str| Err(RpcError::new(RpcErrorCode::InvalidParameter, message));
        let range = match (first.is_range(), range) {
            (false, Some(_)) => {
                return error("Range should not be specified for an un-ranged descriptor");
            }
            (true, None) => return error("Range must be specified for a ranged descriptor"),
            (_, range) => range.unwrap_or((0, 0)),
        };
        let mut lists = Vec::with_capacity(descriptors.len());
        for descriptor in &descriptors {
            lists.push(addresses_at(descriptor, range, &keys, self.params())?);
        }
        if lists.len() == 1 {
            return Ok(lists.swap_remove(0));
        }
        let mut result = Value::array();
        for list in lists {
            result.push(list).map_err(type_error)?;
        }
        Ok(result)
    }
}
