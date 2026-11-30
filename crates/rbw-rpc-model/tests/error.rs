//! Error codes and the error value: `spec/01-transport.md` TR-043 and the status rows of TR-034.
//!
//! The code table below is `enum RPCErrorCode` of `core:src/rpc/protocol.h:49-116`, taken from the
//! header by script: line, enumerator, value. The HTTP statuses are the answers of the Core 32.1 binary
//! in `conformance/probes/core-32.1/results/results.json`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;

use rbw_json::Value;
use rbw_rpc_model::{RpcError, RpcErrorCode};

const RESULTS_JSON: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../conformance/probes/core-32.1/results/results.json"
));

/// `(line of core:src/rpc/protocol.h, enumerator, value)`; three enumerators are aliases of another.
const CORE_RPC_ERROR_CODES: [(u32, &str, &str); 44] = [
    (54, "RPC_INVALID_REQUEST", "-32600"),
    (57, "RPC_METHOD_NOT_FOUND", "-32601"),
    (58, "RPC_INVALID_PARAMS", "-32602"),
    (61, "RPC_INTERNAL_ERROR", "-32603"),
    (62, "RPC_PARSE_ERROR", "-32700"),
    (65, "RPC_MISC_ERROR", "-1"),
    (66, "RPC_TYPE_ERROR", "-3"),
    (67, "RPC_INVALID_ADDRESS_OR_KEY", "-5"),
    (68, "RPC_OUT_OF_MEMORY", "-7"),
    (69, "RPC_INVALID_PARAMETER", "-8"),
    (70, "RPC_DATABASE_ERROR", "-20"),
    (71, "RPC_DESERIALIZATION_ERROR", "-22"),
    (72, "RPC_VERIFY_ERROR", "-25"),
    (73, "RPC_VERIFY_REJECTED", "-26"),
    (74, "RPC_VERIFY_ALREADY_IN_UTXO_SET", "-27"),
    (75, "RPC_IN_WARMUP", "-28"),
    (76, "RPC_METHOD_DEPRECATED", "-32"),
    (77, "RPC_LIMIT_EXCEEDED", "-37"),
    (80, "RPC_TRANSACTION_ERROR", "RPC_VERIFY_ERROR"),
    (81, "RPC_TRANSACTION_REJECTED", "RPC_VERIFY_REJECTED"),
    (84, "RPC_CLIENT_NOT_CONNECTED", "-9"),
    (85, "RPC_CLIENT_IN_INITIAL_DOWNLOAD", "-10"),
    (86, "RPC_CLIENT_NODE_ALREADY_ADDED", "-23"),
    (87, "RPC_CLIENT_NODE_NOT_ADDED", "-24"),
    (88, "RPC_CLIENT_NODE_NOT_CONNECTED", "-29"),
    (89, "RPC_CLIENT_INVALID_IP_OR_SUBNET", "-30"),
    (90, "RPC_CLIENT_P2P_DISABLED", "-31"),
    (91, "RPC_CLIENT_NODE_CAPACITY_REACHED", "-34"),
    (94, "RPC_CLIENT_MEMPOOL_DISABLED", "-33"),
    (97, "RPC_WALLET_ERROR", "-4"),
    (98, "RPC_WALLET_INSUFFICIENT_FUNDS", "-6"),
    (99, "RPC_WALLET_INVALID_LABEL_NAME", "-11"),
    (100, "RPC_WALLET_KEYPOOL_RAN_OUT", "-12"),
    (101, "RPC_WALLET_UNLOCK_NEEDED", "-13"),
    (102, "RPC_WALLET_PASSPHRASE_INCORRECT", "-14"),
    (103, "RPC_WALLET_WRONG_ENC_STATE", "-15"),
    (104, "RPC_WALLET_ENCRYPTION_FAILED", "-16"),
    (105, "RPC_WALLET_ALREADY_UNLOCKED", "-17"),
    (106, "RPC_WALLET_NOT_FOUND", "-18"),
    (107, "RPC_WALLET_NOT_SPECIFIED", "-19"),
    (108, "RPC_WALLET_ALREADY_LOADED", "-35"),
    (109, "RPC_WALLET_ALREADY_EXISTS", "-36"),
    (
        112,
        "RPC_WALLET_INVALID_ACCOUNT_NAME",
        "RPC_WALLET_INVALID_LABEL_NAME",
    ),
    (115, "RPC_FORBIDDEN_BY_SAFE_MODE", "-2"),
];

#[test]
fn the_codes_are_cores() {
    let numbered: Vec<(&str, i32)> = CORE_RPC_ERROR_CODES
        .iter()
        .filter_map(|&(_, name, value)| Some((name, value.parse().ok()?)))
        .collect();
    let ours: Vec<(&str, i32)> = RpcErrorCode::ALL
        .iter()
        .map(|c| (c.name(), c.code()))
        .collect();
    assert_eq!(ours, numbered);
    assert_eq!(ours.len(), 41);

    let codes: BTreeSet<i32> = ours.iter().map(|&(_, code)| code).collect();
    assert_eq!(codes.len(), 41, "a code is used twice");
    for &code in RpcErrorCode::ALL {
        assert_eq!(RpcErrorCode::from_code(code.code()), Some(code));
    }
    for unknown in [
        0,
        1,
        -38,
        -32000,
        -32599,
        -32604,
        -32699,
        -32701,
        i32::MIN,
        i32::MAX,
    ] {
        assert_eq!(RpcErrorCode::from_code(unknown), None, "{unknown}");
    }

    // The aliases (core:src/rpc/protocol.h:80-81, :112).
    let aliases = [
        ("RPC_TRANSACTION_ERROR", RpcErrorCode::TRANSACTION_ERROR),
        (
            "RPC_TRANSACTION_REJECTED",
            RpcErrorCode::TRANSACTION_REJECTED,
        ),
        (
            "RPC_WALLET_INVALID_ACCOUNT_NAME",
            RpcErrorCode::WALLET_INVALID_ACCOUNT_NAME,
        ),
    ];
    let core_aliases: Vec<(&str, &str)> = CORE_RPC_ERROR_CODES
        .iter()
        .filter(|(_, _, value)| value.parse::<i32>().is_err())
        .map(|&(_, name, value)| (name, value))
        .collect();
    assert_eq!(core_aliases.len(), aliases.len());
    for ((name, target), (alias, ours)) in core_aliases.into_iter().zip(aliases) {
        assert_eq!(name, alias);
        assert_eq!(ours.name(), target);
    }

    // The codes this crate itself answers with.
    assert_eq!(RpcErrorCode::MiscError.code(), -1);
    assert_eq!(RpcErrorCode::TypeError.code(), -3);
    assert_eq!(RpcErrorCode::InvalidParameter.code(), -8);
}

/// `JSONErrorReply` (`core:src/httprpc.cpp:41-58`): 400 for -32600, 404 for -32601, 500 otherwise.
/// Recorded: every JSON-RPC 1 singleton of the probe that was answered with an error.
#[test]
fn http_status_follows_the_recorded_answers() {
    for &code in RpcErrorCode::ALL {
        let expected = match code.code() {
            -32600 => 400,
            -32601 => 404,
            _ => 500,
        };
        assert_eq!(code.http_status(), expected, "{}", code.name());
        assert_eq!(RpcError::new(code, "x").http_status(), expected);
    }

    let results = Value::read(RESULTS_JSON).unwrap();
    let transport = results.find_value("transport");
    let mut seen = BTreeSet::new();
    for (key, case) in transport.keys().iter().zip(transport.values()) {
        let key = std::str::from_utf8(key).unwrap();
        let Ok(body) = case.find_value("body").get_str() else {
            continue;
        };
        let Ok(reply) = Value::read(body) else {
            continue;
        };
        // A version 2 reply is answered 200 whatever the code, and a batch is an array: neither is
        // decided by the code (core:src/httprpc.cpp:126-127, :132-183).
        if !reply.is_object() || reply.exists("jsonrpc") || reply.find_value("error").is_null() {
            continue;
        }
        let code = reply
            .find_value("error")
            .find_value("code")
            .get_int::<i32>()
            .unwrap();
        let code = RpcErrorCode::from_code(code).unwrap_or_else(|| panic!("{key}: code {code}"));
        let http = case.find_value("http").get_int::<u16>().unwrap();
        assert_eq!(code.http_status(), http, "{key}");
        seen.insert((code.code(), http));
    }
    assert_eq!(
        seen,
        BTreeSet::from([
            (-32700, 500),
            (-32601, 404),
            (-32600, 400),
            (-8, 500),
            (-3, 500)
        ])
    );
}

/// `JSONRPCError` (`core:src/rpc/request.cpp:75-81`).
#[test]
fn the_error_object() {
    let error = RpcError::new(RpcErrorCode::MethodNotFound, "Method not found");
    assert_eq!(
        error.to_value().write(),
        br#"{"code":-32601,"message":"Method not found"}"#
    );
    assert_eq!(error.to_string(), "-32601: Method not found");
    assert_eq!(error.message, b"Method not found");
    // Recorded: the error object of `v1_unknown_method`.
    let results = Value::read(RESULTS_JSON).unwrap();
    let body = results
        .find_value("transport")
        .find_value("v1_unknown_method")
        .find_value("body");
    let reply = Value::read(body.get_str().unwrap()).unwrap();
    assert_eq!(reply.find_value("error"), &error.to_value());

    // Bytes in, bytes out; JSON escaping is the writer's.
    let odd = RpcError::new(
        RpcErrorCode::InvalidParameter,
        b"Unknown named parameter \"\n\xff".to_vec(),
    );
    assert_eq!(
        odd.to_value()
            .find_value("message")
            .get_str_bytes()
            .unwrap(),
        b"Unknown named parameter \"\n\xff"
    );
    assert_eq!(
        odd.to_value().write(),
        b"{\"code\":-8,\"message\":\"Unknown named parameter \\\"\\n\xff\"}"
    );
    assert_eq!(odd.to_string(), "-8: Unknown named parameter \"\n\u{fffd}");
    let boxed: Box<dyn std::error::Error> = Box::new(odd.clone());
    assert_eq!(boxed.to_string(), odd.to_string());
}
