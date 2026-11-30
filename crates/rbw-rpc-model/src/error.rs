//! Core's RPC error codes and the error value every component answers with: ports of `RPCErrorCode`
//! (`core:src/rpc/protocol.h:49`) and `JSONRPCError` (`core:src/rpc/request.cpp:75`).

use std::fmt;

use rbw_json::Value;

macro_rules! rpc_error_codes {
    ($( $(#[$doc:meta])* $variant:ident = $code:literal, $name:literal; )+) => {
        /// `RPCErrorCode` (`core:src/rpc/protocol.h:49-116`). Each variant's first doc line is Core's name
        /// for it, which [`RpcErrorCode::name`] returns; Core's aliases are the associated constants.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum RpcErrorCode {
            $( $(#[$doc])* $variant, )+
        }

        impl RpcErrorCode {
            /// Every code, in the order of `core:src/rpc/protocol.h`.
            pub const ALL: &'static [RpcErrorCode] = &[ $( RpcErrorCode::$variant, )+ ];

            /// The number that goes into the reply's `"code"`.
            pub const fn code(self) -> i32 {
                match self { $( RpcErrorCode::$variant => $code, )+ }
            }

            /// Core's enumerator name, such as `RPC_MISC_ERROR`.
            pub const fn name(self) -> &'static str {
                match self { $( RpcErrorCode::$variant => $name, )+ }
            }

            /// The code with this number, if Core 32.1 defines one.
            pub const fn from_code(code: i32) -> Option<RpcErrorCode> {
                match code {
                    $( $code => Some(RpcErrorCode::$variant), )+
                    _ => None,
                }
            }
        }
    };
}

rpc_error_codes! {
    /// `RPC_INVALID_REQUEST` (`core:src/rpc/protocol.h:54`): mapped to HTTP 400, never an application error.
    InvalidRequest = -32600, "RPC_INVALID_REQUEST";
    /// `RPC_METHOD_NOT_FOUND` (`core:src/rpc/protocol.h:57`): mapped to HTTP 404.
    MethodNotFound = -32601, "RPC_METHOD_NOT_FOUND";
    /// `RPC_INVALID_PARAMS` (`core:src/rpc/protocol.h:58`).
    InvalidParams = -32602, "RPC_INVALID_PARAMS";
    /// `RPC_INTERNAL_ERROR` (`core:src/rpc/protocol.h:61`): genuine errors of the server only.
    InternalError = -32603, "RPC_INTERNAL_ERROR";
    /// `RPC_PARSE_ERROR` (`core:src/rpc/protocol.h:62`).
    ParseError = -32700, "RPC_PARSE_ERROR";
    /// `RPC_MISC_ERROR` (`core:src/rpc/protocol.h:65`): `std::exception` thrown in command handling.
    MiscError = -1, "RPC_MISC_ERROR";
    /// `RPC_TYPE_ERROR` (`core:src/rpc/protocol.h:66`): unexpected type was passed as parameter.
    TypeError = -3, "RPC_TYPE_ERROR";
    /// `RPC_INVALID_ADDRESS_OR_KEY` (`core:src/rpc/protocol.h:67`).
    InvalidAddressOrKey = -5, "RPC_INVALID_ADDRESS_OR_KEY";
    /// `RPC_OUT_OF_MEMORY` (`core:src/rpc/protocol.h:68`).
    OutOfMemory = -7, "RPC_OUT_OF_MEMORY";
    /// `RPC_INVALID_PARAMETER` (`core:src/rpc/protocol.h:69`): invalid, missing or duplicate parameter.
    InvalidParameter = -8, "RPC_INVALID_PARAMETER";
    /// `RPC_DATABASE_ERROR` (`core:src/rpc/protocol.h:70`).
    DatabaseError = -20, "RPC_DATABASE_ERROR";
    /// `RPC_DESERIALIZATION_ERROR` (`core:src/rpc/protocol.h:71`).
    DeserializationError = -22, "RPC_DESERIALIZATION_ERROR";
    /// `RPC_VERIFY_ERROR` (`core:src/rpc/protocol.h:72`); alias `RPC_TRANSACTION_ERROR`.
    VerifyError = -25, "RPC_VERIFY_ERROR";
    /// `RPC_VERIFY_REJECTED` (`core:src/rpc/protocol.h:73`); alias `RPC_TRANSACTION_REJECTED`.
    VerifyRejected = -26, "RPC_VERIFY_REJECTED";
    /// `RPC_VERIFY_ALREADY_IN_UTXO_SET` (`core:src/rpc/protocol.h:74`).
    VerifyAlreadyInUtxoSet = -27, "RPC_VERIFY_ALREADY_IN_UTXO_SET";
    /// `RPC_IN_WARMUP` (`core:src/rpc/protocol.h:75`): client still warming up.
    InWarmup = -28, "RPC_IN_WARMUP";
    /// `RPC_METHOD_DEPRECATED` (`core:src/rpc/protocol.h:76`).
    MethodDeprecated = -32, "RPC_METHOD_DEPRECATED";
    /// `RPC_LIMIT_EXCEEDED` (`core:src/rpc/protocol.h:77`): a bounded resource is at capacity.
    LimitExceeded = -37, "RPC_LIMIT_EXCEEDED";
    /// `RPC_CLIENT_NOT_CONNECTED` (`core:src/rpc/protocol.h:84`).
    ClientNotConnected = -9, "RPC_CLIENT_NOT_CONNECTED";
    /// `RPC_CLIENT_IN_INITIAL_DOWNLOAD` (`core:src/rpc/protocol.h:85`).
    ClientInInitialDownload = -10, "RPC_CLIENT_IN_INITIAL_DOWNLOAD";
    /// `RPC_CLIENT_NODE_ALREADY_ADDED` (`core:src/rpc/protocol.h:86`).
    ClientNodeAlreadyAdded = -23, "RPC_CLIENT_NODE_ALREADY_ADDED";
    /// `RPC_CLIENT_NODE_NOT_ADDED` (`core:src/rpc/protocol.h:87`).
    ClientNodeNotAdded = -24, "RPC_CLIENT_NODE_NOT_ADDED";
    /// `RPC_CLIENT_NODE_NOT_CONNECTED` (`core:src/rpc/protocol.h:88`).
    ClientNodeNotConnected = -29, "RPC_CLIENT_NODE_NOT_CONNECTED";
    /// `RPC_CLIENT_INVALID_IP_OR_SUBNET` (`core:src/rpc/protocol.h:89`).
    ClientInvalidIpOrSubnet = -30, "RPC_CLIENT_INVALID_IP_OR_SUBNET";
    /// `RPC_CLIENT_P2P_DISABLED` (`core:src/rpc/protocol.h:90`).
    ClientP2pDisabled = -31, "RPC_CLIENT_P2P_DISABLED";
    /// `RPC_CLIENT_NODE_CAPACITY_REACHED` (`core:src/rpc/protocol.h:91`).
    ClientNodeCapacityReached = -34, "RPC_CLIENT_NODE_CAPACITY_REACHED";
    /// `RPC_CLIENT_MEMPOOL_DISABLED` (`core:src/rpc/protocol.h:94`).
    ClientMempoolDisabled = -33, "RPC_CLIENT_MEMPOOL_DISABLED";
    /// `RPC_WALLET_ERROR` (`core:src/rpc/protocol.h:97`): unspecified problem with the wallet.
    WalletError = -4, "RPC_WALLET_ERROR";
    /// `RPC_WALLET_INSUFFICIENT_FUNDS` (`core:src/rpc/protocol.h:98`).
    WalletInsufficientFunds = -6, "RPC_WALLET_INSUFFICIENT_FUNDS";
    /// `RPC_WALLET_INVALID_LABEL_NAME` (`core:src/rpc/protocol.h:99`); alias `RPC_WALLET_INVALID_ACCOUNT_NAME`.
    WalletInvalidLabelName = -11, "RPC_WALLET_INVALID_LABEL_NAME";
    /// `RPC_WALLET_KEYPOOL_RAN_OUT` (`core:src/rpc/protocol.h:100`).
    WalletKeypoolRanOut = -12, "RPC_WALLET_KEYPOOL_RAN_OUT";
    /// `RPC_WALLET_UNLOCK_NEEDED` (`core:src/rpc/protocol.h:101`).
    WalletUnlockNeeded = -13, "RPC_WALLET_UNLOCK_NEEDED";
    /// `RPC_WALLET_PASSPHRASE_INCORRECT` (`core:src/rpc/protocol.h:102`).
    WalletPassphraseIncorrect = -14, "RPC_WALLET_PASSPHRASE_INCORRECT";
    /// `RPC_WALLET_WRONG_ENC_STATE` (`core:src/rpc/protocol.h:103`).
    WalletWrongEncState = -15, "RPC_WALLET_WRONG_ENC_STATE";
    /// `RPC_WALLET_ENCRYPTION_FAILED` (`core:src/rpc/protocol.h:104`).
    WalletEncryptionFailed = -16, "RPC_WALLET_ENCRYPTION_FAILED";
    /// `RPC_WALLET_ALREADY_UNLOCKED` (`core:src/rpc/protocol.h:105`).
    WalletAlreadyUnlocked = -17, "RPC_WALLET_ALREADY_UNLOCKED";
    /// `RPC_WALLET_NOT_FOUND` (`core:src/rpc/protocol.h:106`): invalid wallet specified.
    WalletNotFound = -18, "RPC_WALLET_NOT_FOUND";
    /// `RPC_WALLET_NOT_SPECIFIED` (`core:src/rpc/protocol.h:107`): several wallets loaded, none named.
    WalletNotSpecified = -19, "RPC_WALLET_NOT_SPECIFIED";
    /// `RPC_WALLET_ALREADY_LOADED` (`core:src/rpc/protocol.h:108`).
    WalletAlreadyLoaded = -35, "RPC_WALLET_ALREADY_LOADED";
    /// `RPC_WALLET_ALREADY_EXISTS` (`core:src/rpc/protocol.h:109`).
    WalletAlreadyExists = -36, "RPC_WALLET_ALREADY_EXISTS";
    /// `RPC_FORBIDDEN_BY_SAFE_MODE` (`core:src/rpc/protocol.h:115`): reserved, unused.
    ForbiddenBySafeMode = -2, "RPC_FORBIDDEN_BY_SAFE_MODE";
}

impl RpcErrorCode {
    /// `RPC_TRANSACTION_ERROR` (`core:src/rpc/protocol.h:80`).
    pub const TRANSACTION_ERROR: RpcErrorCode = RpcErrorCode::VerifyError;
    /// `RPC_TRANSACTION_REJECTED` (`core:src/rpc/protocol.h:81`).
    pub const TRANSACTION_REJECTED: RpcErrorCode = RpcErrorCode::VerifyRejected;
    /// `RPC_WALLET_INVALID_ACCOUNT_NAME` (`core:src/rpc/protocol.h:112`).
    pub const WALLET_INVALID_ACCOUNT_NAME: RpcErrorCode = RpcErrorCode::WalletInvalidLabelName;

    /// The HTTP status of an error reply that carries this code, where the JSON-RPC layer picks the status
    /// by code: `JSONErrorReply` (`core:src/httprpc.cpp:41-58`) answers 400 for `RPC_INVALID_REQUEST`, 404
    /// for `RPC_METHOD_NOT_FOUND` and 500 for every other code.
    ///
    /// That function runs for a JSON-RPC 1 request that failed and for a request whose envelope did not
    /// parse. An error raised while executing a JSON-RPC 2 request, and every item of a batch, is answered
    /// with HTTP 200 whatever its code (`core:src/httprpc.cpp:124-129`, `:132-183`): that choice belongs
    /// to the envelope layer, not to the code.
    pub const fn http_status(self) -> u16 {
        match self {
            RpcErrorCode::InvalidRequest => 400,
            RpcErrorCode::MethodNotFound => 404,
            _ => 500,
        }
    }
}

/// An RPC error: what Core throws as the object `JSONRPCError` builds (`core:src/rpc/request.cpp:75-81`).
///
/// The message is bytes, as Core's `std::string` is: `Unknown named parameter <name>` carries a key of
/// the request, and a key need not be UTF-8. No function of this crate puts a parameter VALUE into a
/// message; the only request data a message can hold is a parameter name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpcError {
    /// The error code.
    pub code: RpcErrorCode,
    /// The message, exactly as Core words it.
    pub message: Vec<u8>,
}

impl RpcError {
    /// `JSONRPCError(code, message)` (`core:src/rpc/request.cpp:75`).
    pub fn new(code: RpcErrorCode, message: impl Into<Vec<u8>>) -> RpcError {
        RpcError {
            code,
            message: message.into(),
        }
    }

    /// The error object of a reply, `{"code":<int>,"message":<string>}` in that order
    /// (`core:src/rpc/request.cpp:77-80`).
    pub fn to_value(&self) -> Value {
        let mut error = Value::object();
        // `error` is an object, the only thing `push_kv` checks.
        let _ = error.push_kv("code", Value::int(i64::from(self.code.code())));
        let _ = error.push_kv("message", Value::str(self.message.clone()));
        error
    }

    /// The HTTP status [`RpcErrorCode::http_status`] gives for this error's code.
    pub fn http_status(&self) -> u16 {
        self.code.http_status()
    }
}

impl fmt::Display for RpcError {
    /// `<code>: <message>`, with message bytes that are not UTF-8 replaced. For logs and test output; a
    /// reply carries [`RpcError::to_value`].
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: {}",
            self.code.code(),
            String::from_utf8_lossy(&self.message)
        )
    }
}

impl std::error::Error for RpcError {}
