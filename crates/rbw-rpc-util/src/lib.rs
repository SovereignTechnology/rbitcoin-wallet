//! What Core's RPC methods share and what needs addresses or transactions: the parts of `core:src/rpc/util.cpp` and
//! `core:src/rpc/rawtransaction_util.cpp`, `core:src/merkleblock.cpp`, and `core:src/external_signer.cpp`, for `rbw-util` and for the wallet processes. The
//! parts that need neither are in `rbw-rpc-model`, which the edge links too.
//!
//! An error's message can hold a parameter: a transaction id, an address, a descriptor with its keys. It goes to the client that sent it, as in
//! Core, and into no log.

mod args;
mod decode;
mod describe;
mod descriptor;
mod external_signer;
mod merkleblock;
mod psbt;
mod signing;
mod transaction;

pub use args::{get_error, parse_hash, parse_hash_member, parse_hex, type_error};
pub use decode::{script_to_asm, script_to_value, sighash_to_str, tx_to_value};
pub use describe::describe_address;
pub use descriptor::{
    add_and_get_multisig_destination, descriptor_error, eval_descriptor_string_or_object,
    hex_to_pub_key, parse_descriptor_range, parse_output_type,
};
pub use external_signer::{ExternalSigner, SignFailure, SignerError};
pub use merkleblock::{MerkleBlock, PartialMerkleTree, StreamError};
pub use psbt::{decode_psbt, encode_psbt, psbt_error};
pub use signing::{
    parse_prevouts, parse_sighash_string, sign_transaction_result_to_json, sign_transaction_to_json,
};
pub use transaction::{
    MAX_BIP125_RBF_SEQUENCE, Output, add_inputs, add_outputs, construct_transaction,
    normalize_outputs, parse_outputs, signals_opt_in_rbf,
};

use rbw_json::Value;

/// Sets one member of a new object. The object is one, the only thing `push_kv` checks.
pub fn put(object: &mut Value, key: &str, value: Value) {
    let _ = object.push_kv(key, value);
}
