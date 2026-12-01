//! The methods. Each names its function in Core.

use rbw_coreutil::hex_str;
use rbw_json::Value;
use rbw_keys::destination::{Destination, script_for_destination};
use rbw_keys::key::randomize_context;
use rbw_keys::key_io::{decode_destination, decode_secret, encode_destination};
use rbw_keys::signmessage::{MessageVerification, message_sign, message_verify};
use rbw_keys::{AddressParams, SignError};
use rbw_rpc_model::{RpcError, RpcErrorCode, method};
use rbw_worker::{Call, Handler, UTIL_METHODS};
use rustix::rand::{GetRandomFlags, getrandom};

/// The handler of the process.
#[derive(Debug, Clone, Copy)]
pub struct Util {
    params: &'static AddressParams,
}

impl Util {
    /// A handler for one chain.
    pub fn new(params: &'static AddressParams) -> Self {
        Self { params }
    }
}

impl Handler for Util {
    /// The part of `CRPCTable::execute` after the method is found (`core:src/rpc/server.cpp:868-911`), for a
    /// call whose warmup, whitelist and envelope the edge has dealt with.
    fn call(&self, call: &Call) -> Result<Vec<u8>, RpcError> {
        let not_found = || RpcError::new(RpcErrorCode::MethodNotFound, "Method not found");
        let method = method(&call.method)
            .filter(|method| UTIL_METHODS.contains(&method.name))
            .ok_or_else(not_found)?;
        // The edge sends what its scanner found to be an array or an object (`core:src/rpc/request.cpp:249-256`).
        let params = Value::read(&call.params)
            .ok()
            .filter(|params| params.is_array() || params.is_object())
            .ok_or_else(|| {
                RpcError::new(
                    RpcErrorCode::InvalidRequest,
                    "Params must be an array or object",
                )
            })?;
        let params = method.prepare(&params)?;
        let result = match method.name {
            "signmessagewithprivkey" => self.sign_message_with_priv_key(&params),
            "validateaddress" => self.validate_address(&params),
            "verifymessage" => self.verify_message(&params),
            _ => Err(not_found()),
        }?;
        Ok(result.write())
    }

    /// Core mixes 32 random bytes into libsecp256k1's blinding when it starts (`core:src/key.cpp:474-480`); here
    /// each thread has its own. Without them the results are the same.
    fn thread_started(&self) {
        let mut seed = [0; 32];
        if getrandom(&mut seed, GetRandomFlags::empty()) == Ok(seed.len()) {
            randomize_context(&seed);
        }
    }
}

/// A string parameter. `Method::prepare` has found it to be one; the bytes of a JSON string are UTF-8.
fn text(params: &Value, index: usize) -> Result<&str, RpcError> {
    params
        .at(index)
        .get_str()
        .map_err(|e| RpcError::new(RpcErrorCode::MiscError, e.to_string()))
}

/// Sets one member of a new object. The object is one, the only thing `push_kv` checks.
fn put(object: &mut Value, key: &str, value: Value) {
    let _ = object.push_kv(key, value);
}

impl Util {
    /// `validateaddress` (`core:src/rpc/output_script.cpp:66-96`).
    fn validate_address(&self, params: &Value) -> Result<Value, RpcError> {
        let mut result = Value::object();
        match decode_destination(text(params, 0)?, self.params) {
            Ok(destination) => {
                put(&mut result, "isvalid", Value::bool(true));
                let address = encode_destination(&destination, self.params);
                put(&mut result, "address", Value::str(address));
                let script = script_for_destination(&destination);
                let script = hex_str(script.as_bytes());
                put(&mut result, "scriptPubKey", Value::str(script));
                describe_address(&mut result, &destination);
            }
            Err(error) => {
                put(&mut result, "isvalid", Value::bool(false));
                let mut locations = Value::array();
                for location in error.locations.unwrap_or_default() {
                    let location = i64::try_from(location).unwrap_or(i64::MAX);
                    let _ = locations.push(Value::int(location));
                }
                put(&mut result, "error_locations", locations);
                put(&mut result, "error", Value::str(error.message));
            }
        }
        Ok(result)
    }

    /// `verifymessage` (`core:src/rpc/signmessage.cpp:44-66`).
    fn verify_message(&self, params: &Value) -> Result<Value, RpcError> {
        let outcome = message_verify(
            text(params, 0)?,
            text(params, 1)?,
            text(params, 2)?,
            self.params,
        );
        let error = |code, message: &str| Err(RpcError::new(code, message));
        match outcome {
            MessageVerification::InvalidAddress => {
                error(RpcErrorCode::InvalidAddressOrKey, "Invalid address")
            }
            MessageVerification::AddressNoKey => {
                error(RpcErrorCode::TypeError, "Address does not refer to key")
            }
            MessageVerification::MalformedSignature => {
                error(RpcErrorCode::TypeError, "Malformed base64 encoding")
            }
            MessageVerification::PubKeyNotRecovered | MessageVerification::NotSigned => {
                Ok(Value::bool(false))
            }
            MessageVerification::Verified => Ok(Value::bool(true)),
        }
    }

    /// `signmessagewithprivkey` (`core:src/rpc/signmessage.cpp:90-108`).
    fn sign_message_with_priv_key(&self, params: &Value) -> Result<Value, RpcError> {
        let error = |message: &str| RpcError::new(RpcErrorCode::InvalidAddressOrKey, message);
        let key = decode_secret(text(params, 0)?, self.params)
            .ok_or_else(|| error("Invalid private key"))?;
        let signature =
            message_sign(&key, text(params, 1)?).map_err(|_: SignError| error("Sign failed"))?;
        Ok(Value::str(signature))
    }
}

/// `DescribeAddress` (`core:src/rpc/util.cpp:273-355`), into the members of `result`.
fn describe_address(result: &mut Value, destination: &Destination) {
    let mut describe = |is_script: Option<bool>, witness: Option<Option<(u8, &[u8])>>| {
        if let Some(is_script) = is_script {
            put(result, "isscript", Value::bool(is_script));
        }
        put(result, "iswitness", Value::bool(witness.is_some()));
        if let Some(Some((version, program))) = witness {
            put(result, "witness_version", Value::int(version.into()));
            put(result, "witness_program", Value::str(hex_str(program)));
        }
    };
    match destination {
        Destination::None(_) | Destination::PubKey(_) => {}
        Destination::PubKeyHash(_) => describe(Some(false), None),
        Destination::ScriptHash(_) => describe(Some(true), None),
        Destination::WitnessV0KeyHash(hash) => describe(Some(false), Some(Some((0, hash)))),
        Destination::WitnessV0ScriptHash(hash) => describe(Some(true), Some(Some((0, hash)))),
        Destination::WitnessV1Taproot(key) => describe(Some(true), Some(Some((1, &key.0)))),
        Destination::PayToAnchor => describe(Some(true), Some(None)),
        Destination::WitnessUnknown(unknown) => {
            describe(None, Some(Some((unknown.version(), unknown.program()))))
        }
    }
}
