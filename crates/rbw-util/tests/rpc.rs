//! The methods as the edge calls them: Core's lists and functional tests, and the checks of `CRPCTable::execute`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod core_validateaddress;

use rbw_json::Value;
use rbw_keys::params::{MAIN, REGTEST};
use rbw_rpc_model::{RpcError, RpcErrorCode};
use rbw_util::Util;
use rbw_worker::{Call, Handler, UTIL_METHODS};

fn call_on(util: &Util, method: &str, params: &str) -> Result<Value, RpcError> {
    let call = Call {
        method: method.into(),
        user: b"user".to_vec(),
        peer: None,
        wallet: None,
        params: params.into(),
    };
    util.call(&call)
        .map(|result| Value::read(result).expect("a result is JSON"))
}

fn regtest(method: &str, params: &str) -> Result<Value, RpcError> {
    call_on(&Util::new(&REGTEST), method, params)
}

fn error(code: RpcErrorCode, message: &str) -> Result<Value, RpcError> {
    Err(RpcError::new(code, message))
}

fn json(text: &str) -> Value {
    Value::read(text).unwrap()
}

/// `core:test/functional/rpc_validateaddress.py:179-199`.
#[test]
fn core_validateaddress_main() {
    let util = Util::new(&MAIN);
    let validate =
        |address: &str| call_on(&util, "validateaddress", &format!("[\"{address}\"]")).unwrap();
    for (address, message, locations) in core_validateaddress::INVALID_DATA {
        let list = locations.iter().map(i64::to_string).collect::<Vec<_>>();
        let expected = format!(
            r#"{{"isvalid":false,"error_locations":[{}],"error":"{message}"}}"#,
            list.join(",")
        );
        assert_eq!(
            validate(address).write(),
            expected.into_bytes(),
            "{message}"
        );
    }
    for (address, script) in core_validateaddress::VALID_DATA {
        let info = validate(address);
        assert!(info.find_value("isvalid").is_true());
        assert_eq!(info.find_value("scriptPubKey").get_str().unwrap(), *script);
        assert_eq!(
            info.find_value("address").get_str().unwrap(),
            address.to_lowercase()
        );
        assert!(info.find_value("error").is_null());
        assert!(info.find_value("error_locations").is_null());
    }
}

/// `core:test/functional/rpc_invalid_address_message.py:63-93`.
#[test]
fn core_invalid_address_message() {
    const SEGWIT_OR_BASE58: &str = "Invalid or unsupported Segwit (Bech32) or Base58 encoding.";
    const CHECKSUM: &str = "Invalid checksum or length of Base58 address (P2PKH or P2SH)";
    let invalid: &[(&str, &str, &str)] = &[
        (
            "bcrt1s0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v8n0nx0muaewav25430mtr",
            "Invalid Bech32 address program size (41 bytes)",
            "[]",
        ),
        (
            "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7k7grplx",
            SEGWIT_OR_BASE58,
            "[]",
        ),
        (
            "bcrt1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqdmchcc",
            "Version 1+ witness address must use Bech32m checksum",
            "[]",
        ),
        (
            "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7k35mrzd",
            "Version 0 witness address must use Bech32 checksum",
            "[]",
        ),
        (
            "bcrt130xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqynjegk",
            "Invalid Bech32 address witness version",
            "[]",
        ),
        (
            "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kqqq5k3my",
            "Invalid Bech32 v0 address program size (21 bytes), per BIP141",
            "[]",
        ),
        (
            "bcrt1q049edschfnwystcqnsvyfpj23mpsg3jcedq9xv049edschfnwystcqnsvyfpj23mpsg3jcedq9xv049edschfnwystcqnsvyfpj23m",
            "Bech32 string too long",
            "[90]",
        ),
        (
            "bcrt1q049edschfnwystcqnsvyfpj23mpsg3jcedq9xv",
            "Invalid Bech32 checksum",
            "[9]",
        ),
        (
            "bcrt1qax9suht3qv95sw33xavx8crpxduefdrsvgsklu",
            "Invalid Bech32 checksum",
            "[22,43]",
        ),
        (
            "BCRT1QPLMTZKC2XHARPPZDLNPAQL78RSHJ68U32RAH7R",
            "Invalid Bech32 checksum",
            "[38]",
        ),
        (
            "bcrtq049ldschfnwystcqnsvyfpj23mpsg3jcedq9xv",
            "Missing separator",
            "[]",
        ),
        (
            "bcrt1q04oldschfnwystcqnsvyfpj23mpsg3jcedq9xv",
            "Invalid Base 32 character",
            "[8]",
        ),
        (
            "bcrt1qdg3myrgvzw7ml8q0ejxhlkyxn7vl9r56yzkfgvzclrf4hkpx9yfqhpsuks",
            "Invalid Bech32 checksum",
            "[19,30]",
        ),
        (
            "bcrt1ptmp74ayg7p24uslctssvjm06q5phz4yrxucgnv",
            "Invalid Bech32 checksum",
            "[5]",
        ),
        (
            "17VZNX1SN5NtKa8UQFxwQbFeFc3iqRYhem",
            "Invalid or unsupported Base58-encoded address.",
            "[]",
        ),
        ("mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJJfn", CHECKSUM, "[]"),
        (
            "2VKf7XKMrp4bVNVmuRbyCewkP8FhGLP2E54LHDPakr9Sq5mtU2",
            CHECKSUM,
            "[]",
        ),
        ("asfah14i8fajz0123f", SEGWIT_OR_BASE58, "[]"),
        (
            "1q049ldschfnwystcqnsvyfpj23mpsg3jcedq9xv",
            SEGWIT_OR_BASE58,
            "[]",
        ),
    ];
    for (address, message, locations) in invalid {
        let info = regtest("validateaddress", &format!("[\"{address}\"]")).unwrap();
        let expected =
            format!(r#"{{"isvalid":false,"error_locations":{locations},"error":"{message}"}}"#);
        assert_eq!(info.write(), expected.into_bytes(), "{message}");
    }
    for address in [
        "bcrt1qtmp74ayg7p24uslctssvjm06q5phz4yrxucgnv",
        "bcrt1p424qxxyd0r",
        "BCRT1QPLMTZKC2XHARPPZDLNPAQL78RSHJ68U33RAH7R",
        "bcrt1qdg3myrgvzw7ml9q0ejxhlkyxm7vl9r56yzkfgvzclrf4hkpx9yfqhpsuks",
        "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn",
    ] {
        let info = regtest("validateaddress", &format!("[\"{address}\"]")).unwrap();
        assert!(info.find_value("isvalid").is_true(), "{address}");
    }
    // `:95-99`. The error for a missing argument is the whole help text.
    let missing = regtest("validateaddress", "[]").unwrap_err();
    assert_eq!(missing.code, RpcErrorCode::MiscError);
    let text = String::from_utf8(missing.message).unwrap();
    assert!(text.contains("Return information about the given bitcoin address."));
    let null = regtest("validateaddress", "[null]").unwrap_err();
    assert_eq!(null.code, RpcErrorCode::TypeError);
    let text = String::from_utf8(null.message).unwrap();
    assert!(text.contains("JSON value of type null is not of expected type string"));
}

/// `DescribeAddressVisitor` (`core:src/rpc/util.cpp:273-350`): the members of each kind, in order.
#[test]
fn every_kind_of_address_is_described() {
    let util = Util::new(&MAIN);
    for (address, details) in [
        // pubkeyhash, scripthash
        (
            "15CRxFdyRpGZLW9w8HnHvVduizdL5jKNbs",
            r#""isscript":false,"iswitness":false"#,
        ),
        (
            "3B5fQsEXEaV8v6U3ejYc8XaKXAkyQj2MjV",
            r#""isscript":true,"iswitness":false"#,
        ),
        // BIP173, BIP350
        (
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            r#""isscript":false,"iswitness":true,"witness_version":0,"witness_program":"751e76e8199196d454941c45d1b3a323f1433bd6""#,
        ),
        (
            "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3",
            r#""isscript":true,"iswitness":true,"witness_version":0,"witness_program":"1863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262""#,
        ),
        (
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
            r#""isscript":true,"iswitness":true,"witness_version":1,"witness_program":"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798""#,
        ),
        ("bc1pfeessrawgf", r#""isscript":true,"iswitness":true"#),
        (
            "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs",
            r#""iswitness":true,"witness_version":2,"witness_program":"751e76e8199196d454941c45d1b3a323""#,
        ),
    ] {
        let info = call_on(&util, "validateaddress", &format!("[\"{address}\"]")).unwrap();
        let text = String::from_utf8(info.write()).unwrap();
        let head = format!(r#"{{"isvalid":true,"address":"{address}","scriptPubKey":""#);
        assert!(text.starts_with(&head), "{text}");
        assert!(text.ends_with(&format!(r#"",{details}}}"#)), "{text}");
    }
}

/// `core:test/functional/rpc_signmessagewithprivkey.py:29-61`.
#[test]
fn core_signmessagewithprivkey() {
    const KEY: &str = "cUeKHd5orzT3mz8P9pxyREHfsWtVfgsfDjiZZBcjUBAaGk1BTj7N";
    const ADDRESS: &str = "mpLQjfK79b7CCV4VMJWEWAj5Mpx8Up5zxB";
    const MESSAGE: &str = "This is just a test message";
    const SIGNATURE: &str =
        "INbVnW4e6PeRmsv2Qgu8NuopvrVjkcxob+sX8OcZG0SALhWybUjzMLPdAsXI46YZGb0KQTRii+wWIQzRpG/U+S0=";
    let sign = |params: &str| regtest("signmessagewithprivkey", params);
    let verify = |params: &str| regtest("verifymessage", params);
    assert_eq!(
        sign(&format!(r#"["{KEY}","{MESSAGE}"]"#)),
        Ok(Value::str(SIGNATURE))
    );
    // By name, in any order.
    assert_eq!(
        sign(&format!(r#"{{"message":"{MESSAGE}","privkey":"{KEY}"}}"#)),
        Ok(Value::str(SIGNATURE))
    );
    let yes = format!(r#"["{ADDRESS}","{SIGNATURE}","{MESSAGE}"]"#);
    assert_eq!(verify(&yes), Ok(Value::bool(true)));
    let no = format!(r#"["{ADDRESS}","{SIGNATURE}","{MESSAGE}."]"#);
    assert_eq!(verify(&no), Ok(Value::bool(false)));
    let nothing = format!(r#"["{ADDRESS}","{}=","x"]"#, "A".repeat(87));
    assert_eq!(verify(&nothing), Ok(Value::bool(false)));
    // An address that is not of a key hash: the two of Core's test are derived from descriptors.
    for address in [
        "bcrt1qtmp74ayg7p24uslctssvjm06q5phz4yrxucgnv",
        "2N2JD6wb56AfK4tfmM6PwdVmoYk2dCKf4Br",
    ] {
        assert_eq!(
            verify(&format!(r#"["{address}","{SIGNATURE}","{MESSAGE}"]"#)),
            error(RpcErrorCode::TypeError, "Address does not refer to key")
        );
    }
    let dummies = |n: usize| format!("[{}]", vec!["\"dummy\""; n].join(","));
    for n in [0, 1, 3, 4, 5] {
        let refused = sign(&dummies(n)).unwrap_err();
        assert_eq!(refused.code, RpcErrorCode::MiscError);
        assert!(refused.message.starts_with(b"signmessagewithprivkey"));
    }
    for n in [0, 1, 2, 4, 5] {
        let refused = verify(&dummies(n)).unwrap_err();
        assert_eq!(refused.code, RpcErrorCode::MiscError);
        assert!(refused.message.starts_with(b"verifymessage"));
    }
    assert_eq!(
        sign(&format!(r#"["invalid_key","{MESSAGE}"]"#)),
        error(RpcErrorCode::InvalidAddressOrKey, "Invalid private key")
    );
    assert_eq!(
        verify(&format!(r#"["invalid_addr","{SIGNATURE}","{MESSAGE}"]"#)),
        error(RpcErrorCode::InvalidAddressOrKey, "Invalid address")
    );
    assert_eq!(
        verify(&format!(r#"["{ADDRESS}","invalid_sig","{MESSAGE}"]"#)),
        error(RpcErrorCode::TypeError, "Malformed base64 encoding")
    );
}

/// Every method of the list has a handler, and nothing else is answered, whatever the edge sends.
#[test]
fn the_list_is_what_is_answered() {
    assert!(UTIL_METHODS.is_sorted());
    for name in UTIL_METHODS {
        let refused = regtest(name, "[]").unwrap_err();
        assert_eq!(refused.code, RpcErrorCode::MiscError, "{name}");
    }
    for name in [
        "",
        "getblockcount",
        "Validateaddress",
        "stop",
        "createmultisig",
    ] {
        assert_eq!(
            regtest(name, "[]"),
            error(RpcErrorCode::MethodNotFound, "Method not found"),
            "{name}"
        );
    }
}

#[test]
fn parameters_that_are_none_are_an_error() {
    for params in ["", "[", "1", "null", "\"a\"", "[\"a\"", "[]]", "\u{0}"] {
        assert_eq!(
            regtest("validateaddress", params),
            error(
                RpcErrorCode::InvalidRequest,
                "Params must be an array or object"
            ),
            "{params:?}"
        );
    }
    assert!(json("[]").is_array());
}
