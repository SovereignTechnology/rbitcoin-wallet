//! The methods. Each names its function in Core.

use std::sync::atomic::{AtomicBool, Ordering};

use rbw_chainlink::{ChainSource, QueryError};
use rbw_coreutil::hex_str;
use rbw_json::Value;
use rbw_keys::destination::script_for_destination;
use rbw_keys::key::randomize_context;
use rbw_keys::key_io::{decode_destination, decode_secret, encode_destination};
use rbw_keys::signmessage::{MessageVerification, message_sign, message_verify};
use rbw_keys::transaction::{CURRENT_VERSION, encode_hex_tx};
use rbw_keys::{AddressParams, SignError, Transaction};
use rbw_rpc_model::{RpcError, RpcErrorCode, method};
use rbw_rpc_util::{
    ExternalSigner, construct_transaction, describe_address, get_error, put, type_error,
};
use rbw_signerlink::Signer;
use rbw_worker::{CONVERTED_METHODS, Call, Handler, UTIL_METHODS};
use rustix::rand::{GetRandomFlags, getrandom};

use crate::psbt;
use crate::scan::Scans;

/// The handler of the process.
#[derive(Debug)]
pub struct Util<C> {
    params: &'static AddressParams,
    pub(crate) chain: C,
    pub(crate) tx_index: bool,
    pub(crate) scans: Scans,
    pub(crate) filter_scans: Scans,
    /// `None` without `-signer`.
    signer: Option<Box<dyn Signer>>,
    /// Core's `!IsRPCRunning()`.
    interrupted: AtomicBool,
}

impl<C: ChainSource> Util<C> {
    /// A handler for one chain, which `chain` answers for. `tx_index` is the operator's `-txindex`.
    pub fn new(params: &'static AddressParams, chain: C, tx_index: bool) -> Self {
        Self {
            params,
            chain,
            tx_index,
            scans: Scans::default(),
            filter_scans: Scans::default(),
            signer: None,
            interrupted: AtomicBool::new(false),
        }
    }

    /// The same with a way to the external signer of `-signer`.
    #[must_use]
    pub fn with_signer(mut self, signer: Box<dyn Signer>) -> Self {
        self.signer = Some(signer);
        self
    }

    /// What answers for the chain.
    pub fn chain(&self) -> &C {
        &self.chain
    }

    /// The chain's, for addresses and keys.
    pub(crate) fn params(&self) -> &'static AddressParams {
        self.params
    }

    /// `RpcInterruptionPoint` (`core:src/rpc/server.cpp:683-686`).
    pub(crate) fn interruption_point(&self) -> Result<(), RpcError> {
        if self.interrupted.load(Ordering::Acquire) {
            return Err(query_error(QueryError::Interrupted));
        }
        Ok(())
    }
}

impl<C: ChainSource> Handler for Util<C> {
    /// The part of `CRPCTable::execute` after the method is found (`core:src/rpc/server.cpp:868-911`), for a
    /// call whose warmup, whitelist and envelope the edge has dealt with.
    fn call(&self, call: &Call) -> Result<Vec<u8>, RpcError> {
        let not_found = || RpcError::new(RpcErrorCode::MethodNotFound, "Method not found");
        let method = method(&call.method)
            .filter(|method| {
                UTIL_METHODS.contains(&method.name) || CONVERTED_METHODS.contains(&method.name)
            })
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
            "analyzepsbt" => psbt::analyze_psbt(&params),
            "combinepsbt" => psbt::combine_psbt(&params),
            "combinerawtransaction" => self.combine_raw_transaction(&params),
            "converttopsbt" => psbt::convert_to_psbt(&params),
            "createmultisig" => self.create_multisig(&params),
            "createpsbt" => self.create_psbt(&params),
            "createrawtransaction" => self.create_raw_transaction(&params),
            "decodepsbt" => self.decode_psbt(&params),
            "deriveaddresses" => self.derive_addresses(&params),
            "descriptorprocesspsbt" => self.descriptor_process_psbt(&params),
            "enumeratesigners" => self.enumerate_signers(),
            "finalizepsbt" => psbt::finalize_psbt(&params),
            "generateblock" => self.generate_block(&params),
            "generatetodescriptor" => self.generate_to_descriptor(&params),
            "getdescriptoractivity" => self.get_descriptor_activity(&params),
            "getdescriptorinfo" => self.get_descriptor_info(&params),
            "gettxoutproof" => self.get_tx_out_proof(&params),
            "joinpsbts" => psbt::join_psbts(&params),
            "scanblocks" => self.scan_blocks(&params),
            "scantxoutset" => self.scan_tx_out_set(&params),
            "signmessagewithprivkey" => self.sign_message_with_priv_key(&params),
            "signrawtransactionwithkey" => self.sign_raw_transaction_with_key(&params),
            "utxoupdatepsbt" => self.utxo_update_psbt(&params),
            "validateaddress" => self.validate_address(&params),
            "verifymessage" => self.verify_message(&params),
            "verifytxoutproof" => self.verify_tx_out_proof(&params),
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

    /// For good: this process is stopped next.
    fn interrupt(&self) {
        self.interrupted.store(true, Ordering::Release);
    }
}

/// What the caller is told when the node cannot be asked: the words the edge has for a call it hands to the node
/// (`spec/01` section 8).
pub(crate) fn query_error(query: QueryError) -> RpcError {
    let error = |code, message: &str| RpcError::new(code, message);
    match query {
        QueryError::NotServing => error(RpcErrorCode::InWarmup, "Waiting for the node"),
        QueryError::Overloaded => error(RpcErrorCode::InternalError, "Work queue depth exceeded"),
        QueryError::Interrupted => error(RpcErrorCode::ClientNotConnected, "Shutting down"),
        QueryError::BlockUnknown => error(RpcErrorCode::InvalidAddressOrKey, "Block not found"),
        // `CheckBlockDataAvailability` (`core:src/rpc/blockchain.cpp:711-724`).
        QueryError::BlockPruned => {
            error(RpcErrorCode::MiscError, "Block not available (pruned data)")
        }
        QueryError::BlockUnavailable => error(
            RpcErrorCode::MiscError,
            "Block not available (not fully downloaded)",
        ),
        QueryError::Late => error(RpcErrorCode::MiscError, &QueryError::Late.to_string()),
        QueryError::Failed(text) => error(RpcErrorCode::MiscError, &text),
    }
}

/// A string parameter. `Method::prepare` has found it to be one; the bytes of a JSON string are UTF-8.
pub(crate) fn text(params: &Value, index: usize) -> Result<&str, RpcError> {
    params.at(index).get_str().map_err(get_error)
}

/// The boolean at `index`, `None` when it is not given.
pub(crate) fn boolean(params: &Value, index: usize) -> Result<Option<bool>, RpcError> {
    let value = params.at(index);
    if value.is_null() {
        return Ok(None);
    }
    value.get_bool().map(Some).map_err(type_error)
}

impl<C: ChainSource> Util<C> {
    /// The transaction of `createrawtransaction` and `createpsbt`.
    pub(crate) fn construct(&self, params: &Value) -> Result<Transaction, RpcError> {
        let rbf = boolean(params, 3)?;
        // `self.Arg<uint32_t>("version")`, and `DEFAULT_RAWTX_VERSION` (`:82`).
        let version = match params.at(4) {
            version if version.is_null() => CURRENT_VERSION,
            version => version.get_int::<u32>().map_err(get_error)?,
        };
        construct_transaction(
            params.at(0),
            params.at(1),
            params.at(2),
            rbf,
            version,
            self.params,
        )
    }

    /// `createrawtransaction` (`core:src/rpc/rawtransaction.cpp:422-431`).
    fn create_raw_transaction(&self, params: &Value) -> Result<Value, RpcError> {
        Ok(Value::str(encode_hex_tx(&self.construct(params)?)))
    }

    /// `enumeratesigners` (`core:src/rpc/external_signer.cpp:45-66`). Here as in Core every exception is of one code.
    fn enumerate_signers(&self) -> Result<Value, RpcError> {
        let error = |text: Vec<u8>| RpcError::new(RpcErrorCode::MiscError, text);
        let Some(link) = self.signer.as_deref() else {
            let text = "Error: restart bitcoind with -signer=<cmd>";
            return Err(error(text.as_bytes().to_vec()));
        };
        let signers =
            ExternalSigner::enumerate(link).map_err(|exception| error(exception.what()))?;
        let mut list = Value::array();
        for signer in &signers {
            let mut one = Value::object();
            put(&mut one, "fingerprint", Value::str(signer.fingerprint()));
            put(&mut one, "name", Value::str(signer.name()));
            let _ = list.push(one);
        }
        let mut result = Value::object();
        put(&mut result, "signers", list);
        Ok(result)
    }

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
