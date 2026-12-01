//! `core:src/wallet/rpc/encrypt.cpp`.

use rbw_json::Value;
use rbw_rpc_model::RpcErrorCode;
use rbw_walletdb::flags::WalletFlags;

use super::util::passphrase;
use super::{Fail, Outcome, Request, error};

/// The longest time a wallet is unlocked for, about three years.
const MAX_SLEEP_TIME: i64 = 100_000_000;

fn empty_passphrase() -> Fail {
    error(RpcErrorCode::InvalidParameter, "passphrase cannot be empty")
}

fn incorrect(text: &str) -> Fail {
    error(RpcErrorCode::WalletPassphraseIncorrect, text)
}

const INCORRECT: &str = "Error: The wallet passphrase entered was incorrect.";

/// `walletpassphrase` (`core:src/wallet/rpc/encrypt.cpp:13-113`). The relock is Core's scheduler's; the process calls
/// [`crate::Wallet::relock_if_due`] for it.
pub(super) fn wallet_passphrase(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    let _unlock = wallet.unlock_guard();
    {
        let mut guard = wallet.lock();
        let (st, state) = guard.split();
        if !st.has_encryption_keys() {
            return Err(error(
                RpcErrorCode::WalletWrongEncState,
                "Error: running with an unencrypted wallet, but walletpassphrase was called.",
            ));
        }
        let given = passphrase(request.param(0))?;
        let sleep = request.param(1).get_int::<i64>()?;
        if sleep < 0 {
            return Err(error(
                RpcErrorCode::InvalidParameter,
                "Timeout cannot be negative.",
            ));
        }
        let sleep = sleep.min(MAX_SLEEP_TIME);
        if given.expose().is_empty() {
            return Err(empty_passphrase());
        }
        if !state.unlock(st, given.expose())? {
            return Err(incorrect(if given.expose().contains(&0) {
                "Error: The wallet passphrase entered is incorrect. It contains a null character (ie - a zero byte). If the passphrase was set with a version of this software prior to 25.0, please try again with only the characters up to — but not including — the first null character. If this is successful, please set a new passphrase to avoid this issue in the future."
            } else {
                INCORRECT
            }));
        }
        let _ = state.top_up_key_pool(st, 0)?;
        state.relock_time = st.host.time().saturating_add(sleep);
        let millis = u64::try_from(sleep)
            .unwrap_or_default()
            .saturating_mul(1000);
        state.relock_at = Some(st.host.steady_millis().saturating_add(millis));
    }
    Ok(Value::NULL)
}

/// The wallet has no passphrase, or a rescan has it.
fn check_state(wallet: &crate::Wallet, method: &str, before: &str) -> Result<(), Fail> {
    if !wallet.lock().storage.has_encryption_keys() {
        return Err(error(
            RpcErrorCode::WalletWrongEncState,
            format!("Error: running with an unencrypted wallet, but {method} was called."),
        ));
    }
    check_scanning(wallet, before)
}

fn check_scanning(wallet: &crate::Wallet, before: &str) -> Result<(), Fail> {
    if wallet.is_scanning_with_passphrase() {
        return Err(error(
            RpcErrorCode::WalletError,
            format!(
                "Error: the wallet is currently being used to rescan the blockchain for related transactions. Please call `abortrescan` before {before}."
            ),
        ));
    }
    Ok(())
}

/// `walletpassphrasechange` (`core:src/wallet/rpc/encrypt.cpp:118-173`).
pub(super) fn wallet_passphrase_change(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    check_state(&wallet, "walletpassphrasechange", "changing the passphrase")?;
    let old = passphrase(request.param(0))?;
    let new = passphrase(request.param(1))?;
    if old.expose().is_empty() || new.expose().is_empty() {
        return Err(empty_passphrase());
    }
    if !wallet.change_passphrase(old.expose(), new.expose())? {
        return Err(incorrect(if old.expose().contains(&0) {
            "Error: The old wallet passphrase entered is incorrect. It contains a null character (ie - a zero byte). If the old passphrase was set with a version of this software prior to 25.0, please try again with only the characters up to — but not including — the first null character."
        } else {
            INCORRECT
        }));
    }
    Ok(Value::NULL)
}

/// `walletlock` (`core:src/wallet/rpc/encrypt.cpp:178-216`).
pub(super) fn wallet_lock(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    check_state(&wallet, "walletlock", "locking the wallet")?;
    wallet.lock_until_passphrase();
    Ok(Value::NULL)
}

/// `encryptwallet` (`core:src/wallet/rpc/encrypt.cpp:221-282`).
pub(super) fn encrypt_wallet(request: &Request<'_>) -> Outcome {
    let wallet = request.wallet()?;
    let failed = |text: &str| error(RpcErrorCode::WalletEncryptionFailed, text);
    if wallet.is_flag_set(WalletFlags::DISABLE_PRIVATE_KEYS) {
        return Err(failed(
            "Error: wallet does not contain private keys, nothing to encrypt.",
        ));
    }
    if wallet.lock().storage.has_encryption_keys() {
        return Err(error(
            RpcErrorCode::WalletWrongEncState,
            "Error: running with an encrypted wallet, but encryptwallet was called.",
        ));
    }
    check_scanning(&wallet, "encrypting the wallet")?;
    let given = passphrase(request.param(0))?;
    if given.expose().is_empty() {
        return Err(empty_passphrase());
    }
    if !wallet.encrypt(given.expose())? {
        return Err(failed("Error: Failed to encrypt the wallet."));
    }
    Ok(Value::str(
        "wallet encrypted; The keypool has been flushed and a new HD seed was generated. You need to make a new backup with the backupwallet RPC.",
    ))
}
