//! `core:src/wallet/rpc/signmessage.cpp`.

use rbw_json::Value;
use rbw_keys::Destination;
use rbw_rpc_model::RpcErrorCode;
use rbw_spkm::SigningError;

use super::util::{destination, ensure_unlocked};
use super::{Outcome, Request, error};

/// `signmessage` (`core:src/wallet/rpc/signmessage.cpp:14-70`).
pub(super) fn sign_message(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    let guard = wallet.lock();
    let (st, state) = (&guard.storage, &guard.state);
    ensure_unlocked(st)?;
    let message = request.param(1).get_str_bytes()?;
    let address = destination(st, request.param(0), "Invalid address")?;
    let Destination::PubKeyHash(hash) = address else {
        return Err(error(
            RpcErrorCode::TypeError,
            "Address does not refer to key",
        ));
    };
    state
        .sign_message(st, message, &hash)
        .map(Value::str)
        .map_err(|failure| {
            let code = match failure {
                SigningError::SigningFailed => RpcErrorCode::InvalidAddressOrKey,
                SigningError::PrivateKeyNotAvailable => RpcErrorCode::WalletError,
            };
            error(code, failure.to_string())
        })
}
