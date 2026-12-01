//! PSBTs as the arguments and results of RPC methods.

use rbw_json::Value;
use rbw_psbt::{PartiallySignedTransaction, PsbtError, PsbtOutput, decode_base64_psbt};
use rbw_rpc_model::{RpcError, RpcErrorCode};

/// What the script trees of the outputs of one PSBT may take: a leaf of three bytes has a control block of up to 4 kB
/// when the tree is put together (`PsbtOutput::fill_signature_data`). In Core a PSBT beyond this is read, with that
/// memory.
const TREES_MAX: usize = 256 * 1024 * 1024;

/// What the control blocks of an output's script tree take.
fn control_blocks(output: &PsbtOutput) -> usize {
    let block = |depth: u8| usize::from(depth).saturating_mul(32).saturating_add(33);
    output
        .tap_tree
        .leaves()
        .iter()
        .fold(0, |sum: usize, (depth, _, _)| {
            sum.saturating_add(block(*depth))
        })
}

/// `DecodeBase64PSBT` of an argument, and the error the RPC methods have for it.
pub fn decode_psbt(text: &str) -> Result<PartiallySignedTransaction, RpcError> {
    let failed = |reason: &dyn std::fmt::Display| {
        let message = format!("TX decode failed {reason}");
        RpcError::new(RpcErrorCode::DeserializationError, message)
    };
    let psbt = decode_base64_psbt(text).map_err(|error| failed(&error))?;
    let trees = psbt.outputs.iter().map(control_blocks);
    if trees.fold(0, usize::saturating_add) > TREES_MAX {
        return Err(failed(&"the script trees are too large"));
    }
    Ok(psbt)
}

/// A PSBT as the text of a result. The error is what an exception of a stream becomes
/// (`core:src/rpc/server.cpp:891-893`).
pub fn encode_psbt(psbt: &PartiallySignedTransaction) -> Result<Value, RpcError> {
    let text = psbt.to_base64().map_err(|error| {
        let message = format!("{error}: iostream error");
        RpcError::new(RpcErrorCode::MiscError, message)
    })?;
    Ok(Value::str(text))
}

/// `JSONRPCPSBTError` (`core:src/rpc/util.cpp:384-394`, `:410-413`).
pub fn psbt_error(error: PsbtError) -> RpcError {
    let code = match error {
        PsbtError::Unsupported => RpcErrorCode::InvalidParameter,
        PsbtError::SighashMismatch => RpcErrorCode::DeserializationError,
        _ => RpcErrorCode::TRANSACTION_ERROR,
    };
    RpcError::new(code, error.to_string())
}
