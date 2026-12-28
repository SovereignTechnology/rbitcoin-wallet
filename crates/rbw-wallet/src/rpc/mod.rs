//! The RPCs. Each names its function in Core.

mod addresses;
mod backup;
mod coins;
mod encrypt;
mod own;
mod sign;
mod signmessage;
mod spend;
mod transactions;
mod util;
mod wallet;

use rbw_json::{GetError, TypeError, Value};
use rbw_rpc_model::{RpcError, RpcErrorCode, method};
use rbw_rpc_util::{get_error, psbt_error, type_error};
use rbw_spkm::SpkmError;
use rbw_walletdb::Handed;
use rbw_worker::Call;

use crate::chain::ChainError;
use crate::error::WalletError;
use crate::process::{InUse, Process};
use crate::wallet::FillError;

/// Why a method gives no result.
pub(crate) enum Fail {
    /// Core's error.
    Rpc(RpcError),
    /// The wallet's.
    Wallet(WalletError),
}

impl From<RpcError> for Fail {
    fn from(error: RpcError) -> Self {
        Self::Rpc(error)
    }
}

impl From<WalletError> for Fail {
    fn from(error: WalletError) -> Self {
        Self::Wallet(error)
    }
}

impl From<ChainError> for Fail {
    fn from(error: ChainError) -> Self {
        Self::Wallet(error.into())
    }
}

impl From<SpkmError> for Fail {
    fn from(error: SpkmError) -> Self {
        Self::Wallet(error.into())
    }
}

impl From<FillError> for Fail {
    /// `JSONRPCPSBTError` of what `FillPSBT` answers.
    fn from(error: FillError) -> Self {
        match error {
            FillError::Psbt(error) => Self::Rpc(psbt_error(error)),
            FillError::Signer(error) => Self::Wallet(error.into()),
        }
    }
}

impl From<TypeError> for Fail {
    fn from(error: TypeError) -> Self {
        Self::Rpc(type_error(error))
    }
}

impl From<GetError> for Fail {
    fn from(error: GetError) -> Self {
        Self::Rpc(get_error(error))
    }
}

/// `JSONRPCError`.
pub(crate) fn error(code: RpcErrorCode, message: impl Into<Vec<u8>>) -> Fail {
    Fail::Rpc(RpcError::new(code, message))
}

type Outcome = Result<Value, Fail>;

/// A call whose arguments were checked.
pub(crate) struct Request<'a> {
    process: &'a Process,
    call: &'a Call,
    params: &'a Value,
}

impl<'a> Request<'a> {
    /// An argument, null when it is not given.
    fn param(&self, index: usize) -> &'a Value {
        self.params.at(index)
    }

    /// The file the launcher opened at the path of the call, or what it found there instead (`spec/06-security.md`
    /// SE-053). `None` when the edge asked it for none: the process opens the path, if it can.
    fn handed(&self) -> Option<Handed> {
        let id = self.call.file?;
        Some(self.process.take_file(id))
    }

    /// `GetWalletForJSONRPCRequest` (`core:src/wallet/rpc/util.cpp:62-83`). Which wallet it is the edge found out; here it is the process's,
    /// which is perhaps not loaded any more.
    fn wallet(&self) -> Result<InUse<'a>, Fail> {
        let not_found = |text: &str| error(RpcErrorCode::WalletNotFound, text);
        match &self.call.wallet {
            Some(name) if *name != self.process.config.wallet => None,
            _ => self.process.wallet(),
        }
        .ok_or_else(|| {
            if self.call.wallet.is_some() {
                not_found("Requested wallet does not exist or is not loaded")
            } else {
                not_found("No wallet is loaded. Load a wallet using loadwallet or create a new one with createwallet. (Note: A default wallet is no longer automatically created)")
            }
        })
    }
}

type Function = fn(&Request<'_>) -> Outcome;

/// The methods, by name.
const FUNCTIONS: &[(&str, Function)] = &[
    ("abandontransaction", transactions::abandon_transaction),
    ("abortrescan", transactions::abort_rescan),
    ("addhdkey", wallet::add_hd_key),
    ("backupwallet", backup::backup_wallet),
    ("bumpfee", spend::bump_fee),
    ("createwallet", wallet::create_wallet),
    ("createwalletdescriptor", wallet::create_wallet_descriptor),
    ("derivehdkey", wallet::derive_hd_key),
    ("encryptwallet", encrypt::encrypt_wallet),
    ("exportwatchonlywallet", wallet::export_watch_only_wallet),
    ("fundrawtransaction", spend::fund_raw_transaction),
    ("getaddressesbylabel", addresses::get_addresses_by_label),
    ("getaddressinfo", addresses::get_address_info),
    ("getbalance", coins::get_balance),
    ("getbalances", coins::get_balances),
    ("gethdkeys", wallet::get_hd_keys),
    ("getnewaddress", addresses::get_new_address),
    ("getrawchangeaddress", addresses::get_raw_change_address),
    ("getreceivedbyaddress", coins::get_received_by_address),
    ("getreceivedbylabel", coins::get_received_by_label),
    ("gettransaction", transactions::get_transaction),
    ("getwalletinfo", wallet::get_wallet_info),
    ("importdescriptors", backup::import_descriptors),
    ("importprunedfunds", backup::import_pruned_funds),
    ("keypoolrefill", addresses::keypool_refill),
    ("listaddressgroupings", addresses::list_address_groupings),
    ("listdescriptors", backup::list_descriptors),
    ("listlabels", addresses::list_labels),
    ("listlockunspent", coins::list_lock_unspent),
    (
        "listreceivedbyaddress",
        transactions::list_received_by_address,
    ),
    ("listreceivedbylabel", transactions::list_received_by_label),
    ("listsinceblock", transactions::list_since_block),
    ("listtransactions", transactions::list_transactions),
    ("listunspent", coins::list_unspent),
    ("loadwallet", wallet::load_wallet),
    ("lockunspent", coins::lock_unspent),
    ("psbtbumpfee", spend::psbt_bump_fee),
    ("rbw_deleteaddressbookentry", own::delete_address_book_entry),
    ("rbw_gettxdetails", own::get_tx_details),
    ("rbw_listreceiverequests", own::list_receive_requests),
    ("rbw_setreceiverequest", own::set_receive_request),
    ("rbw_settxmessages", own::set_tx_messages),
    ("removeprunedfunds", backup::remove_pruned_funds),
    ("rescanblockchain", transactions::rescan_blockchain),
    ("restorewallet", backup::restore_wallet),
    ("send", spend::send),
    ("sendall", spend::send_all),
    ("sendmany", spend::send_many),
    ("sendtoaddress", spend::send_to_address),
    ("setlabel", addresses::set_label),
    ("setwalletflag", wallet::set_wallet_flag),
    ("signmessage", signmessage::sign_message),
    (
        "signrawtransactionwithwallet",
        sign::sign_raw_transaction_with_wallet,
    ),
    ("simulaterawtransaction", wallet::simulate_raw_transaction),
    ("unloadwallet", wallet::unload_wallet),
    ("walletcreatefundedpsbt", spend::wallet_create_funded_psbt),
    ("walletdisplayaddress", addresses::wallet_display_address),
    ("walletlock", encrypt::wallet_lock),
    ("walletpassphrase", encrypt::wallet_passphrase),
    ("walletpassphrasechange", encrypt::wallet_passphrase_change),
    ("walletprocesspsbt", sign::wallet_process_psbt),
];

/// The methods that are answered here, sorted.
pub fn methods() -> impl Iterator<Item = &'static str> {
    FUNCTIONS.iter().map(|(name, _)| *name)
}

/// Answers a call: the part of `CRPCTable::execute` after the method is found (`core:src/rpc/server.cpp:865-895`), for a call whose warmup,
/// whitelist and envelope the edge has dealt with.
pub fn call(process: &Process, call: &Call) -> Result<Vec<u8>, RpcError> {
    let answer = answer(process, call);
    // A file the launcher handed for the call that the call did not take goes with its end.
    if let Some(id) = call.file {
        process.drop_file(id);
    }
    answer
}

fn answer(process: &Process, call: &Call) -> Result<Vec<u8>, RpcError> {
    let not_found = || RpcError::new(RpcErrorCode::MethodNotFound, "Method not found");
    if process.is_broken() {
        return Err(RpcError::new(
            RpcErrorCode::WalletError,
            "The wallet has to be loaded again: what is in memory is not what is in its file",
        ));
    }
    let method = method(&call.method).ok_or_else(not_found)?;
    let function = FUNCTIONS
        .iter()
        .find(|(name, _)| *name == method.name)
        .map(|(_, function)| function)
        .ok_or_else(not_found)?;
    // The edge sends what its scanner found to be an array or an object (`core:src/rpc/request.cpp:250-257`).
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
    let request = Request {
        process,
        call,
        params: &params,
    };
    match function(&request) {
        Ok(result) => Ok(result.write()),
        Err(Fail::Rpc(error)) => Err(error),
        Err(Fail::Wallet(error)) => Err(wallet_error(process, error)),
    }
}

/// The code for a chain that did not answer: whether to ask again is what a client reads from it.
pub fn chain_error_code(error: &ChainError) -> RpcErrorCode {
    match error {
        ChainError::Away(_) => RpcErrorCode::InWarmup,
        ChainError::Lost(_) => RpcErrorCode::WalletError,
    }
}

/// What `ExecuteCommand` makes of an exception (`core:src/rpc/server.cpp:889-894`), and the errors that are only ours.
fn wallet_error(process: &Process, error: WalletError) -> RpcError {
    let code = match &error {
        WalletError::Exception(_) | WalletError::Internal(_) | WalletError::Database(_) => {
            RpcErrorCode::MiscError
        }
        WalletError::Fatal(_) => {
            process.set_broken();
            RpcErrorCode::MiscError
        }
        WalletError::PrivateKeysRefused => RpcErrorCode::WalletError,
        WalletError::Chain(error) => chain_error_code(error),
        WalletError::Signer(error) => return error.clone().into_rpc_error(),
    };
    RpcError::new(code, error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_method_is_in_the_table_and_they_are_sorted() {
        let names: Vec<&str> = methods().collect();
        assert!(names.is_sorted());
        for name in &names {
            assert!(method(name).is_some(), "{name}");
        }
        for name in rbw_worker::WALLET_METHODS {
            assert!(names.contains(name), "{name}");
        }
        for method in rbw_rpc_model::own_methods() {
            assert!(names.contains(&method.name), "{}", method.name);
        }
    }
}
