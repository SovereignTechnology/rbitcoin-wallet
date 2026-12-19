//! The methods as the edge calls them: Core's lists and functional tests, and the checks of `CRPCTable::execute`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;
mod core_validateaddress;

use common::List;
use rbw_json::Value;
use rbw_keys::AddressParams;
use rbw_keys::params::{MAIN, REGTEST};
use rbw_rpc_model::{RpcError, RpcErrorCode};
use rbw_signerlink::{AskError, Reply, Request};
use rbw_util::Util;
use rbw_worker::{CONVERTED_METHODS, Call, Handler, UTIL_METHODS};

fn call_on(util: &Util<List>, method: &str, params: &str) -> Result<Value, RpcError> {
    let call = Call {
        method: method.into(),
        user: b"user".to_vec(),
        peer: None,
        wallet: None,
        file: None,
        params: params.into(),
    };
    util.call(&call)
        .map(|result| Value::read(result).expect("a result is JSON"))
}

fn util(params: &'static AddressParams) -> Util<List> {
    Util::new(params, List::default(), false)
}

fn regtest(method: &str, params: &str) -> Result<Value, RpcError> {
    call_on(&util(&REGTEST), method, params)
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
    let util = util(&MAIN);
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
    let util = util(&MAIN);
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

/// An argument of the wrong type (`core:src/rpc/util.cpp:655-666`): the text is in a list of what is wrong.
fn wrong_type(refused: RpcError, text: &str) {
    assert_eq!(refused.code, RpcErrorCode::TypeError);
    let message = String::from_utf8(refused.message).unwrap();
    assert!(message.contains(text), "{message}");
}

/// `core:test/functional/rpc_rawtransaction.py:252-345` (`createrawtransaction_tests`), but for what it compares with
/// `decoderawtransaction` and with its own framework: the transactions here are the bytes BIP144 and Core's
/// serialization give.
#[test]
fn core_createrawtransaction() {
    const TXID: &str = "1d1d4e24ed99057e84c3f80fd8fbec79ed9e1acee37da269356ecea000000000";
    const ADDRESS: &str = "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn";
    const ADDRESS2: &str = "2N2JD6wb56AfK4tfmM6PwdVmoYk2dCKf4Br";
    let create = |params: &str| regtest("createrawtransaction", params);
    let refused = |params: &str| create(params).unwrap_err();
    let invalid = |message: &str| error(RpcErrorCode::InvalidParameter, message);

    // Required parameters, and one too many.
    for params in ["[]", "[[]]", r#"[[],{},0,false,2,3,"foo"]"#] {
        let refused = refused(params);
        assert_eq!(refused.code, RpcErrorCode::MiscError);
        assert!(refused.message.starts_with(b"createrawtransaction"));
    }
    for version in [0, 4] {
        assert_eq!(
            create(&format!("[[],{{}},0,false,{version}]")),
            invalid("Invalid parameter, version out of range(1~3)")
        );
    }
    // The version is read before anything is looked at.
    for version in ["-1", "4294967296", "1.5"] {
        assert_eq!(
            create(&format!(r#"[[],"foo",-1,false,{version}]"#)),
            error(RpcErrorCode::MiscError, "JSON integer out of range")
        );
    }

    // Inputs.
    wrong_type(
        refused(r#"["foo",{}]"#),
        "JSON value of type string is not of expected type array",
    );
    assert_eq!(
        create(r#"[["foo"],{}]"#),
        error(
            RpcErrorCode::TypeError,
            "JSON value of type string is not of expected type object"
        )
    );
    assert_eq!(
        create("[[{}],{}]"),
        error(
            RpcErrorCode::TypeError,
            "JSON value of type null is not of expected type string"
        )
    );
    assert_eq!(
        create(r#"[[{"txid":"foo"}],{}]"#),
        invalid("txid must be of length 64 (not 3, for 'foo')")
    );
    let not_hex = "ZZZ7bb8b1697ea987f3b223ba7819250cae33efacb068d23dc24859824a77844";
    assert_eq!(
        create(&format!(r#"[[{{"txid":"{not_hex}"}}],{{}}]"#)),
        invalid(&format!(
            "txid must be hexadecimal string (not '{not_hex}')"
        ))
    );
    for vout in ["", r#","vout":"foo""#, r#","vout":null"#] {
        assert_eq!(
            create(&format!(r#"[[{{"txid":"{TXID}"{vout}}}],{{}}]"#)),
            invalid("Invalid parameter, missing vout key")
        );
    }
    assert_eq!(
        create(&format!(r#"[[{{"txid":"{TXID}","vout":-1}}],{{}}]"#)),
        invalid("Invalid parameter, vout cannot be negative")
    );
    for vout in ["2147483648", "0.5", "1e0"] {
        assert_eq!(
            create(&format!(r#"[[{{"txid":"{TXID}","vout":{vout}}}],{{}}]"#)),
            error(RpcErrorCode::MiscError, "JSON integer out of range")
        );
    }
    for sequence in ["-1", "4294967296"] {
        assert_eq!(
            create(&format!(
                r#"[[{{"txid":"{TXID}","vout":1,"sequence":{sequence}}}],{{"{ADDRESS}":1}}]"#
            )),
            invalid("Invalid parameter, sequence number is out of range")
        );
    }

    // Outputs.
    assert_eq!(
        create(r#"[[],"foo"]"#),
        error(
            RpcErrorCode::TypeError,
            "JSON value of type string is not of expected type array"
        )
    );
    assert_eq!(
        create("[[],null]"),
        invalid("Invalid parameter, output argument must be non-null")
    );
    for outputs in ["{}", "[]"] {
        // Version 2, no inputs, no outputs, lock time 0.
        assert_eq!(
            create(&format!("[[],{outputs}]")),
            Ok(Value::str("02000000000000000000"))
        );
    }
    for (data, text) in [
        ("\"foo\"", "foo"),
        ("\"\"", ""),
        ("true", "1"),
        ("null", ""),
    ] {
        assert_eq!(
            create(&format!(r#"[[],{{"data":{data}}}]"#)),
            invalid(&format!("Data must be hexadecimal string (not '{text}')"))
        );
    }
    assert_eq!(
        create(r#"[[],{"foo":0}]"#),
        error(
            RpcErrorCode::InvalidAddressOrKey,
            "Invalid Bitcoin address: foo"
        )
    );
    // The amount is read before the address is judged.
    for name in [ADDRESS, "foo"] {
        for (amount, text) in [
            ("\"foo\"", "Invalid amount"),
            ("-1", "Amount out of range"),
            ("21000000.00000001", "Amount out of range"),
            ("true", "Amount is not a number or string"),
        ] {
            assert_eq!(
                create(&format!(r#"[[],{{"{name}":{amount}}}]"#)),
                error(RpcErrorCode::TypeError, text)
            );
        }
    }
    for outputs in [
        format!(r#"{{"{ADDRESS}":1,"{ADDRESS}":1}}"#),
        format!(r#"[{{"{ADDRESS}":1}},{{"{ADDRESS}":1}}]"#),
    ] {
        assert_eq!(
            create(&format!("[[],{outputs}]")),
            invalid(&format!("Invalid parameter, duplicated address: {ADDRESS}"))
        );
    }
    for outputs in [
        r#"[{"data":"aa"},{"data":"bb"}]"#,
        r#"{"data":"aa","data":"bb"}"#,
    ] {
        assert_eq!(
            create(&format!("[[],{outputs}]")),
            invalid("Invalid parameter, duplicate key: data")
        );
    }
    for outputs in [r#"[{"a":1,"b":2}]"#, "[{}]"] {
        assert_eq!(
            create(&format!("[[],{outputs}]")),
            invalid("Invalid parameter, key-value pair must contain exactly one key")
        );
    }
    assert_eq!(
        create(r#"[[],[["key-value pair1"],["2"]]]"#),
        invalid("Invalid parameter, key-value pair not an object as expected")
    );

    // `replaceable` and the lock time.
    let contradicts =
        invalid("Invalid parameter combination: Sequence number(s) contradict replaceable option");
    let with = |sequence: u32, replaceable: &str| {
        create(&format!(
            r#"[[{{"txid":"{TXID}","vout":0,"sequence":{sequence}}}],{{}},0,{replaceable}]"#
        ))
    };
    assert_eq!(with(0xffff_fffe, "true"), contradicts);
    for (sequence, replaceable) in [
        (0xffff_fffd, "true"),
        (0xffff_fffe, "false"),
        (0xffff_fffe, "null"),
    ] {
        assert!(with(sequence, replaceable).is_ok());
    }
    assert!(create("[[],{},0,true]").is_ok());
    wrong_type(
        refused(r#"[[],{},"foo"]"#),
        "JSON value of type string is not of expected type number",
    );
    for lock_time in ["-1", "4294967296"] {
        assert_eq!(
            create(&format!("[[],{{}},{lock_time}]")),
            invalid("Invalid parameter, locktime out of range")
        );
    }
    wrong_type(
        refused(r#"[[],{},0,"foo"]"#),
        "JSON value of type string is not of expected type bool",
    );

    // The bytes. The address pays to a key hash, the other to a script hash; 99 BTC is 0x24e160300.
    let reversed: String = (0..32).rev().map(|i| &TXID[2 * i..2 * i + 2]).collect();
    let script = |address: &str| {
        let info = regtest("validateaddress", &format!("[\"{address}\"]")).unwrap();
        info.find_value("scriptPubKey")
            .get_str()
            .unwrap()
            .to_owned()
    };
    let (one, two) = (script(ADDRESS), script(ADDRESS2));
    assert_eq!((one.len(), two.len()), (50, 46));
    let first = format!("0003164e0200000019{one}");
    let second = format!("0003164e0200000017{two}");
    let bytes = |version: u8, sequence: &str, outputs: &[&str], lock_time: &str| {
        Ok(Value::str(format!(
            "0{version}00000001{reversed}0900000000{sequence}0{}{}{lock_time}",
            outputs.len(),
            outputs.concat()
        )))
    };
    let inputs = format!(r#"[{{"txid":"{TXID}","vout":9}}]"#);
    for outputs in [
        format!(r#"{{"{ADDRESS}":99}}"#),
        format!(r#"[{{"{ADDRESS}":"99.00000000"}}]"#),
    ] {
        assert_eq!(
            create(&format!("[{inputs},{outputs}]")),
            bytes(2, "fdffffff", &[&first], "00000000")
        );
    }
    // Two outputs and data, in the order given; the data's text can be a number.
    for outputs in [
        format!(r#"{{"{ADDRESS}":99,"{ADDRESS2}":99,"data":"99"}}"#),
        format!(r#"[{{"{ADDRESS}":99}},{{"{ADDRESS2}":99}},{{"data":99}}]"#),
    ] {
        assert_eq!(
            create(&format!("[{inputs},{outputs}]")),
            bytes(
                2,
                "fdffffff",
                &[&first, &second, "0000000000000000036a0199"],
                "00000000"
            )
        );
    }
    // Versions, sequence numbers and lock times; by name.
    for version in 1..=3u8 {
        for (replaceable, lock_time, sequence, lock_bytes) in [
            ("true", "0", "fdffffff", "00000000"),
            ("null", "17", "fdffffff", "11000000"),
            ("false", "0", "ffffffff", "00000000"),
            ("false", "17", "feffffff", "11000000"),
            ("false", "4294967295", "feffffff", "ffffffff"),
        ] {
            assert_eq!(
                create(&format!(
                    r#"{{"outputs":{{"{ADDRESS}":99}},"version":{version},"inputs":{inputs},"locktime":{lock_time},"replaceable":{replaceable}}}"#
                )),
                bytes(version, sequence, &[&first], lock_bytes)
            );
        }
    }
    // A sequence number of one's own; one that is no number is passed over.
    for (own, sequence) in [
        ("1000", "e8030000"),
        ("4294967294", "feffffff"),
        ("0", "00000000"),
        ("\"7\"", "fdffffff"),
        ("null", "fdffffff"),
    ] {
        assert_eq!(
            create(&format!(
                r#"[[{{"txid":"{TXID}","vout":9,"sequence":{own}}}],{{"{ADDRESS}":99}}]"#
            )),
            bytes(2, sequence, &[&first], "00000000")
        );
    }
}

/// Every method of the list has a handler, and nothing else is answered, whatever the edge sends.
#[test]
fn the_list_is_what_is_answered() {
    assert!(UTIL_METHODS.is_sorted() && CONVERTED_METHODS.is_sorted());
    for name in UTIL_METHODS.iter().chain(CONVERTED_METHODS) {
        let refused = regtest(name, "[]").unwrap_err();
        assert_eq!(refused.code, RpcErrorCode::MiscError, "{name}");
    }
    for name in [
        "",
        "getblockcount",
        "Validateaddress",
        "stop",
        "gettxoutsetinfo",
    ] {
        assert_eq!(
            regtest(name, "[]"),
            error(RpcErrorCode::MethodNotFound, "Method not found"),
            "{name}"
        );
    }
}

/// `core:src/rpc/external_signer.cpp:45-66`, `core:test/functional/rpc_signer.py:60-110`. What a list has to be is in the tests
/// of `rbw_rpc_util`.
#[test]
fn enumeratesigners() {
    let misc = |message: &[u8]| Err(RpcError::new(RpcErrorCode::MiscError, message));
    assert_eq!(
        regtest("enumeratesigners", "[]"),
        misc(b"Error: restart bitcoind with -signer=<cmd>")
    );
    let with = |reply: Result<Reply, AskError>| {
        let signer = move |request: &Request| {
            assert!(*request == Request::Enumerate);
            reply.clone()
        };
        let util = util(&REGTEST).with_signer(Box::new(signer));
        call_on(&util, "enumeratesigners", "[]")
    };
    let line = |line: &str| {
        with(Ok(Reply::Enumerated {
            command: b"mock \xff.py".to_vec(),
            line: line.into(),
        }))
    };
    assert_eq!(
        line(
            r#"[{"fingerprint":"00000001","type":"trezor","model":"trezor_t"},{"fingerprint":"00000001","type":"trezor","model":"trezor_t"},{"fingerprint":"00000002","type":"trezor","model":"trezor_one"}]"#
        ),
        Ok(json(
            r#"{"signers":[{"fingerprint":"00000001","name":"trezor_t"},{"fingerprint":"00000002","name":"trezor_one"}]}"#
        ))
    );
    assert_eq!(line("[]"), Ok(json(r#"{"signers":[]}"#)));
    // Each exception has the one code, that of a wrong type too.
    assert_eq!(
        line(r#"[{"error":"fingerprint not found"}]"#),
        misc(b"'mock \xff.py' error: fingerprint not found")
    );
    assert_eq!(
        line(r#"[{"fingerprint":1}]"#),
        misc(b"JSON value of type number is not of expected type string")
    );
    assert_eq!(line("{}x"), misc(b"Unable to parse JSON: {}x"));
    let failure = b"RunCommandParseJSON error: process(mock \xff.py enumerate) returned 2: \n";
    assert_eq!(with(Ok(Reply::Failed(failure.to_vec()))), misc(failure));
    assert_eq!(
        with(Err(AskError::Gone)),
        misc(b"The external signer cannot be reached")
    );
    // Parameters there are none.
    let refused = regtest("enumeratesigners", "[1]").unwrap_err();
    assert!(refused.message.starts_with(b"enumeratesigners"));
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
