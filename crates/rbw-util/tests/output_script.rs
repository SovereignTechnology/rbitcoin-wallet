//! `createmultisig`, `deriveaddresses` and `getdescriptorinfo`: Core's functional tests, and what they leave out.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::List;
use rbw_coreutil::{hex_str, try_parse_hex};
use rbw_descriptor::descriptor_checksum;
use rbw_json::Value;
use rbw_keys::key_io::encode_destination;
use rbw_keys::params::{MAIN, REGTEST};
use rbw_keys::{AddressParams, Destination, Script, extract_destination, script_for_destination};
use rbw_rpc_model::{RpcError, RpcErrorCode};
use rbw_util::Util;
use rbw_worker::{Call, Handler};

/// The key of 1, 2 and 3, compressed and not.
const G: [&str; 3] = [
    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
    "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
];
const G_LONG: &str = "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";

/// The extended keys of Core's tests.
const TPRV: &str = "tprv8ZgxMBicQKsPd7Uf69XL1XwhmjHopUGep8GuEiJDZmbQz6o58LninorQAfcKZWARbtRtfnLcJ5MQ2AtHcQJCCRUcMRvmDUjyEmNUWwx8UbK";
const TPUB: &str = "tpubD6NzVbkrYhZ4WaWSyoBvQwbpLkojyoTZPRsgXELWz3Popb3qkjcJyJUGLnL4qHHoQvao8ESaAstxYSnhyswJ76uZPStJRJCTKvosUCJZL5B";

/// `rpc_bip67.json` of Core's functional tests.
const BIP67: &str = include_str!("data/core-32.1/functional-data/rpc_bip67.json");

fn call_on(params: &'static AddressParams, method: &str, args: &str) -> Result<Value, RpcError> {
    let util = Util::new(params, List::default(), false);
    let call = Call {
        method: method.into(),
        user: b"user".to_vec(),
        peer: None,
        wallet: None,
        file: None,
        params: args.into(),
    };
    util.call(&call)
        .map(|result| Value::read(result).expect("a result is JSON"))
}

fn regtest(method: &str, args: &str) -> Result<Value, RpcError> {
    call_on(&REGTEST, method, args)
}

/// A result's text, or the code and the text of an error.
fn written(result: Result<Value, RpcError>) -> Result<String, (i32, String)> {
    match result {
        Ok(value) => Ok(String::from_utf8(value.write()).unwrap()),
        Err(error) => Err((error.code.code(), String::from_utf8(error.message).unwrap())),
    }
}

fn refused(code: i32, message: &str) -> Result<String, (i32, String)> {
    Err((code, message.to_owned()))
}

/// `descsum_create`.
fn with_checksum(descriptor: &str) -> String {
    let checksum = descriptor_checksum(descriptor);
    assert_eq!(checksum.len(), 8, "{descriptor}");
    format!("{descriptor}#{checksum}")
}

fn quoted(texts: &[&str]) -> String {
    let texts: Vec<String> = texts.iter().map(|text| format!("\"{text}\"")).collect();
    format!("[{}]", texts.join(","))
}

/// `core:test/functional/rpc_deriveaddresses.py:14-65`.
#[test]
fn core_deriveaddresses() {
    let derive = |args: &str| written(regtest("deriveaddresses", args));
    let of = |descriptor: &str| derive(&format!("[\"{descriptor}\"]"));
    let in_range = |descriptor: &str, range: &str| {
        derive(&format!("[\"{}\",{range}]", with_checksum(descriptor)))
    };
    const ADDRESS: &str = "bcrt1qjqmxmkpmxt80xz4y3746zgt0q3u3ferr34acd5";
    const NEXT: &str = "bcrt1qhku5rq7jz8ulufe2y6fkcpnlvpsta7rq4442dy";
    const AFTER: &str = "bcrt1qpgptk2gvshyl0s9lqshsmx932l9ccsv265tvaq";

    assert_eq!(of("a"), refused(-5, "Missing checksum"));
    let one = format!("wpkh({TPRV}/1/1/0)");
    assert_eq!(of(&format!("{one}#t6wfjs64")), Ok(quoted(&[ADDRESS])));
    assert_eq!(of(&one), refused(-5, "Missing checksum"));
    assert_eq!(
        of(&format!("wpkh({TPUB}/1/1/0)#s9ga3alw")),
        Ok(quoted(&[ADDRESS]))
    );

    let ranged = format!("wpkh({TPRV}/1/1/*)");
    assert_eq!(with_checksum(&ranged), format!("{ranged}#kft60nuy"));
    assert_eq!(in_range(&ranged, "[1,2]"), Ok(quoted(&[NEXT, AFTER])));
    assert_eq!(in_range(&ranged, "2"), Ok(quoted(&[ADDRESS, NEXT, AFTER])));

    let multipath = format!("wpkh({TPRV}/1/<0;1>/*)");
    assert_eq!(
        in_range(&multipath, "[1,2]"),
        Ok(format!(
            "[{},{}]",
            quoted(&[
                "bcrt1q7c8mdmdktrzs8xgpjmqw90tjn65j5a3yj04m3n",
                "bcrt1qs6n37uzu0v0qfzf0r0csm0dwa7prc0v5uavgy0"
            ]),
            quoted(&[NEXT, AFTER])
        ))
    );

    assert_eq!(
        in_range(&one, "[0,2]"),
        refused(
            -8,
            "Range should not be specified for an un-ranged descriptor"
        )
    );
    let missing = refused(-8, "Range must be specified for a ranged descriptor");
    assert_eq!(of(&with_checksum(&ranged)), missing);
    assert_eq!(in_range(&ranged, "null"), missing);
    for (range, message) in [
        ("10000000000", "End of range is too high"),
        ("[1000000000,2000000000]", "Range is too large"),
        (
            "[2,0]",
            "Range specified as [begin,end] must not have begin after end",
        ),
        ("[-1,0]", "Range should be greater or equal than 0"),
    ] {
        assert_eq!(in_range(&ranged, range), refused(-8, message), "{range}");
    }

    assert_eq!(
        of(&with_checksum(&format!("combo({TPRV}/1/1/0)"))),
        Ok(quoted(&[
            "mtfUoUax9L4tzXARpw1oTGxWyoogp52KhJ",
            ADDRESS,
            "2NDvEwGfpEqJWfybzpKPHF2XH3jwoQV3D7x"
        ]))
    );
    let no_address = refused(-5, "Descriptor does not have a corresponding address");
    assert_eq!(of(&with_checksum(&format!("pk({TPRV})"))), no_address);
    assert_eq!(
        in_range(&ranged, "[2147483647,2147483647]"),
        Ok(quoted(&["bcrt1qtzs23vgzpreks5gtygwxf8tv5rldxvvsyfpdkg"]))
    );
    assert_eq!(
        of(&with_checksum(&format!("wpkh({TPUB}/1'/1/0)"))),
        refused(-5, "Cannot derive script without private keys")
    );
    assert_eq!(
        of(&with_checksum(&format!(
            "multi(1,{TPUB}/1/1/0,{TPUB}/1/1/1)"
        ))),
        no_address
    );
}

/// `core:test/functional/rpc_getdescriptorinfo.py:36-82`, without the key that the test makes up.
#[test]
fn core_getdescriptorinfo() {
    let info =
        |descriptor: &str| written(regtest("getdescriptorinfo", &format!("[\"{descriptor}\"]")));
    let none = regtest("getdescriptorinfo", "[]").unwrap_err();
    assert_eq!(none.code, RpcErrorCode::MiscError);
    assert!(none.message.starts_with(b"getdescriptorinfo"));
    let wrong = regtest("getdescriptorinfo", "[1]").unwrap_err();
    assert_eq!(wrong.code, RpcErrorCode::TypeError);
    assert!(
        String::from_utf8(wrong.message)
            .unwrap()
            .contains("JSON value of type number is not of expected type string")
    );
    assert_eq!(
        info(""),
        refused(-5, "'' is not a valid descriptor function")
    );
    let key = G[0];
    for (descriptor, message) in [
        (
            format!("pk( {key})"),
            format!("pk(): Key ' {key}' is invalid due to whitespace"),
        ),
        (
            format!("pk({key} )"),
            format!("pk(): Key '{key} ' is invalid due to whitespace"),
        ),
        (
            format!("wsh(multi(2, {key},{},{}))", G[1], G[2]),
            format!("Multi: Key ' {key}' is invalid due to whitespace"),
        ),
        (
            format!("wsh(multi(2,{}, {key},{}))", G[1], G[2]),
            format!("Multi: Key ' {key}' is invalid due to whitespace"),
        ),
    ] {
        assert_eq!(info(&descriptor), refused(-5, &message));
    }

    let plain = |descriptor: &str, ranged: bool| {
        let checked = with_checksum(descriptor);
        let expected = format!(
            r#"{{"descriptor":"{checked}","checksum":"{}","isrange":{ranged},"issolvable":true,"hasprivatekeys":false}}"#,
            descriptor_checksum(descriptor)
        );
        assert_eq!(info(descriptor), Ok(expected.clone()));
        assert_eq!(info(&checked), Ok(expected));
    };
    for descriptor in [
        format!("pk({key})"),
        format!("pkh({key})"),
        format!("wpkh({key})"),
        format!("sh(wpkh({key}))"),
        format!("combo({key})"),
        format!("sh(wsh(pkh({key})))"),
        format!("multi(1,{},{})", G[0], G[1]),
        format!("sh(multi(2,{},{}))", G[0], G[1]),
        format!("wsh(multi(2,{},{},{}))", G[0], G[1], G[2]),
        format!("sh(wsh(multi(1,{},{},{})))", G[0], G[1], G[2]),
        format!("pk({TPUB})"),
        format!("pkh({TPUB}/1h/2)"),
    ] {
        plain(&descriptor, false);
    }
    plain(&format!("pkh([d34db33f/44h/0h/0h]{TPUB}/1/*)"), true);
    plain(&format!("wsh(multi(1,{TPUB}/1/0/*,{TPUB}/0/0/*))"), true);

    let multipath = |descriptor: &str, expanded: [&str; 2]| {
        let checked = with_checksum(descriptor);
        let first = with_checksum(expanded[0]);
        let second = with_checksum(expanded[1]);
        let expected = format!(
            r#"{{"descriptor":"{first}","multipath_expansion":["{first}","{second}"],"checksum":"{}","isrange":true,"issolvable":true,"hasprivatekeys":false}}"#,
            descriptor_checksum(descriptor)
        );
        assert_eq!(info(descriptor), Ok(expected.clone()));
        assert_eq!(info(&checked), Ok(expected));
    };
    multipath(
        &format!("wpkh({TPUB}/<0;1>/*)"),
        [&format!("wpkh({TPUB}/0/*)"), &format!("wpkh({TPUB}/1/*)")],
    );
    multipath(
        &format!("wsh(multi(1,{TPUB}/<1;2>/0/*,{TPUB}/<2;3>/0/*))"),
        [
            &format!("wsh(multi(1,{TPUB}/1/0/*,{TPUB}/2/0/*))"),
            &format!("wsh(multi(1,{TPUB}/2/0/*,{TPUB}/3/0/*))"),
        ],
    );
}

/// The checksum is that of what was given, and the descriptor has no private key.
#[test]
fn a_private_key_is_said_and_not_shown() {
    let private = format!("wpkh({TPRV}/1/*)");
    let public = with_checksum(&format!("wpkh({TPUB}/1/*)"));
    let info = written(regtest("getdescriptorinfo", &format!("[\"{private}\"]")));
    assert_eq!(
        info,
        Ok(format!(
            r#"{{"descriptor":"{public}","checksum":"{}","isrange":true,"issolvable":true,"hasprivatekeys":true}}"#,
            descriptor_checksum(&private)
        ))
    );
    // An address has no keys.
    let address = written(regtest(
        "getdescriptorinfo",
        r#"["addr(bcrt1qjqmxmkpmxt80xz4y3746zgt0q3u3ferr34acd5)"]"#,
    ))
    .unwrap();
    assert!(address.contains(r#""issolvable":false,"hasprivatekeys":false"#));
    // A key of another chain is none.
    let main = written(call_on(
        &MAIN,
        "getdescriptorinfo",
        &format!("[\"pk({TPUB})\"]"),
    ));
    assert_eq!(
        main,
        refused(-5, &format!("pk(): key '{TPUB}' is not valid"))
    );
}

/// The output script of `wsh(and_v(v:pk(K),older(144)))`, with the first key.
fn miniscript_output() -> Script {
    let inner = format!("21{}ad029000b2", G[0]);
    let inner = Script::from(try_parse_hex(&inner).unwrap());
    script_for_destination(&Destination::witness_v0_script_hash(&inner))
}

#[test]
fn miniscript() {
    let info =
        |descriptor: &str| written(regtest("getdescriptorinfo", &format!("[\"{descriptor}\"]")));
    let descriptor = format!("wsh(and_v(v:pk({}),older(144)))", G[0]);
    let checked = with_checksum(&descriptor);
    assert_eq!(
        info(&descriptor),
        Ok(format!(
            r#"{{"descriptor":"{checked}","checksum":"{}","isrange":false,"issolvable":true,"hasprivatekeys":false}}"#,
            descriptor_checksum(&descriptor)
        ))
    );
    let (_, destination) = extract_destination(&miniscript_output());
    assert_eq!(
        written(regtest("deriveaddresses", &format!("[\"{checked}\"]"))),
        Ok(quoted(&[&encode_destination(&destination, &REGTEST)]))
    );
    // The private keys are said and not shown, in an error text as well.
    let private = format!("tr({},and_v(v:pk({TPRV}/0/*),older(144)))", G[0]);
    let public = with_checksum(&private.replace(TPRV, TPUB));
    assert_eq!(
        info(&private),
        Ok(format!(
            r#"{{"descriptor":"{public}","checksum":"{}","isrange":true,"issolvable":true,"hasprivatekeys":true}}"#,
            descriptor_checksum(&private)
        ))
    );
    assert_eq!(
        info(&format!("wsh(and_v(v:pk({TPRV}),pk({TPRV})))")),
        refused(
            -5,
            &format!("and_v(v:pk({TPUB}),pk({TPUB})) is not sane: contains duplicate public keys")
        )
    );
    assert_eq!(info("wsh(0)"), refused(-5, "0 is not satisfiable"));
    assert_eq!(
        info("wsh(and_v(0))"),
        refused(-5, "A function is needed within P2WSH")
    );
}

#[test]
fn a_descriptor_without_scripts_has_no_addresses() {
    let descriptor = with_checksum(&format!("unused({TPUB})"));
    assert_eq!(
        written(regtest("deriveaddresses", &format!("[\"{descriptor}\"]"))),
        refused(-1, "Unexpected empty result")
    );
}

/// `test_sortedmulti_descriptors_bip67` (`core:test/functional/rpc_createmultisig.py:213-225`).
#[test]
fn core_bip67() {
    let vectors = Value::read(BIP67).unwrap();
    assert_eq!(vectors.len(), 4);
    for vector in vectors.values() {
        let keys = |name: &str| {
            let keys: Vec<&str> = vector
                .find_value(name)
                .values()
                .iter()
                .map(|key| key.get_str().unwrap())
                .collect();
            keys.join(",")
        };
        let address = vector.find_value("address").get_str().unwrap();
        for descriptor in [
            format!("sh(sortedmulti(2,{}))", keys("keys")),
            format!("sh(multi(2,{}))", keys("sorted_keys")),
        ] {
            assert_eq!(
                written(regtest(
                    "deriveaddresses",
                    &format!("[\"{}\"]", with_checksum(&descriptor))
                )),
                Ok(quoted(&[address])),
                "{descriptor}"
            );
        }
        // The script that the same keys have in that order.
        let sorted = vector.find_value("sorted_keys");
        let made = regtest(
            "createmultisig",
            &format!("[2,{}]", String::from_utf8(sorted.write()).unwrap()),
        )
        .unwrap();
        assert_eq!(made.find_value("address").get_str().unwrap(), address);
        assert_eq!(
            made.find_value("redeemScript").get_str(),
            vector.find_value("script").get_str()
        );
    }
}

/// `do_multisig` (`core:test/functional/rpc_createmultisig.py:91-113`) without the transactions, and the encoding of
/// every n-of-n (`:61-69`).
#[test]
fn core_createmultisig() {
    for (kind, before, after) in [
        ("legacy", "sh(", ")"),
        ("p2sh-segwit", "sh(wsh(", "))"),
        ("bech32", "wsh(", ")"),
    ] {
        for required in 1..=3 {
            let descriptor =
                with_checksum(&format!("{before}multi({required},{}){after}", G.join(",")));
            let made = regtest(
                "createmultisig",
                &format!("[{required},{},\"{kind}\"]", quoted(&G)),
            )
            .unwrap();
            assert_eq!(made.find_value("descriptor").get_str().unwrap(), descriptor);
            assert!(made.find_value("warnings").is_null());
            let address = made.find_value("address").get_str().unwrap();
            assert_eq!(address.starts_with("bcrt"), kind == "bech32");
            assert_eq!(
                written(regtest("deriveaddresses", &format!("[\"{descriptor}\"]"))),
                Ok(quoted(&[address]))
            );
        }
    }
    for count in 1..=20usize {
        let keys = vec![G[0]; count];
        let made = regtest(
            "createmultisig",
            &format!(
                r#"{{"nrequired":{count},"keys":{},"address_type":"bech32"}}"#,
                quoted(&keys)
            ),
        )
        .unwrap();
        // `CScriptOp::encode_op_n` up to 16, a number of one byte after that.
        let number = match count {
            1..=16 => format!("{:02x}", 0x50 + count),
            _ => format!("01{count:02x}"),
        };
        let script = format!("{number}{}{number}ae", format!("21{}", G[0]).repeat(count));
        assert_eq!(made.find_value("redeemScript").get_str().unwrap(), script);
    }
    // Without a type it is a legacy one.
    let default = written(regtest("createmultisig", &format!("[2,{}]", quoted(&G))));
    for given in ["null", "\"legacy\""] {
        assert_eq!(
            written(regtest(
                "createmultisig",
                &format!("[2,{},{given}]", quoted(&G))
            )),
            default
        );
    }
}

/// `test_mixing_uncompressed_and_compressed_keys` (`core:test/functional/rpc_createmultisig.py:190-211`).
#[test]
fn an_uncompressed_key_makes_a_legacy_address() {
    for keys in [
        [G_LONG, G[1], G[2]],
        [G[1], G_LONG, G[2]],
        [G[2], G[1], G_LONG],
    ] {
        let keys = quoted(&keys);
        let legacy = regtest("createmultisig", &format!("[2,{keys},\"legacy\"]")).unwrap();
        assert!(legacy.find_value("warnings").is_null());
        for kind in ["bech32", "p2sh-segwit"] {
            let made = regtest("createmultisig", &format!("[2,{keys},\"{kind}\"]")).unwrap();
            for name in ["address", "redeemScript", "descriptor"] {
                assert_eq!(made.find_value(name), legacy.find_value(name));
            }
            assert_eq!(
                written(Ok(made.find_value("warnings").clone())),
                Ok(quoted(&[
                    "Unable to make chosen address type, please ensure no uncompressed public keys are present."
                ]))
            );
        }
    }
}

/// The errors of `core:test/functional/rpc_createmultisig.py:58-59`, `:71-84`, and those the test does not reach.
#[test]
fn createmultisig_refuses() {
    let make = |args: &str| written(regtest("createmultisig", args));
    let keys = |count: usize| quoted(&vec![G[0]; count]);
    for (args, code, message) in [
        (
            format!("[2,{},\"bech32m\"]", keys(21)),
            -5,
            "createmultisig cannot create bech32m multisig addresses".to_owned(),
        ),
        (
            format!("[16,{},\"legacy\"]", keys(20)),
            -8,
            "redeemScript exceeds size limit: 684 > 520".to_owned(),
        ),
        (
            format!("[16,{},\"p2sh-segwit\"]", keys(21)),
            -8,
            "Number of keys involved in the multisignature address creation > 20\nReduce the number"
                .to_owned(),
        ),
        (
            format!("[2,{},\"unknown\"]", keys(2)),
            -5,
            "Unknown address type 'unknown'".to_owned(),
        ),
        (
            format!("[2,{},\"\"]", keys(2)),
            -5,
            "Unknown address type ''".to_owned(),
        ),
        (
            "[0,[]]".to_owned(),
            -8,
            "a multisignature address must require at least one key to redeem".to_owned(),
        ),
        (
            "[1,[]]".to_owned(),
            -8,
            "not enough keys supplied (got 0 keys, but need at least 1 to redeem)".to_owned(),
        ),
        (
            format!("[3,{}]", keys(2)),
            -8,
            "not enough keys supplied (got 2 keys, but need at least 3 to redeem)".to_owned(),
        ),
        (
            "[1,[\"xx\"]]".to_owned(),
            -5,
            "Pubkey \"xx\" must be a hex string".to_owned(),
        ),
        (
            "[1,[\"00\"]]".to_owned(),
            -5,
            "Pubkey \"00\" must have a length of either 33 or 65 bytes".to_owned(),
        ),
        (
            // A key is looked at before the type of the address.
            format!("[1,[\"05{}\"],\"nothing\"]", &G[0][2..]),
            -5,
            format!(
                "Pubkey \"05{}\" must be cryptographically valid.",
                &G[0][2..]
            ),
        ),
        (
            "[1,[1]]".to_owned(),
            -3,
            "JSON value of type number is not of expected type string".to_owned(),
        ),
        (
            format!("[3000000000,{}]", keys(2)),
            -1,
            "JSON integer out of range".to_owned(),
        ),
    ] {
        assert_eq!(make(&args), refused(code, &message), "{args}");
    }
}

/// What the node is asked with for a call that has a descriptor in it.
fn converted(method: &str, args: &str) -> Result<String, (i32, String)> {
    written(regtest(method, args))
}

/// The scripts of `core:test/functional/rpc_generate.py:46-66`, and the places of the other parameters.
#[test]
fn a_descriptor_to_mine_to_becomes_its_script() {
    const LONG: &str = "0408ef68c46d20596cc3f6ddf7c8794f71913add807f1dc55949fa805d764d191c0b7ce6894c126fce0babc6663042f3dde9b0cf76467ea315514e5a6731149c67";
    let script_of = |address: &str| {
        let info = regtest("validateaddress", &format!("[\"{address}\"]")).unwrap();
        let script = info
            .find_value("scriptPubKey")
            .get_str()
            .unwrap()
            .to_owned();
        assert!(!script.is_empty());
        script
    };
    let segwit = script_of("bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080");
    let legacy = script_of("mkc9STceoCcjoXEXe6cm66iJbmjM6zR9B2");
    let miniscript = hex_str(miniscript_output().as_bytes());
    for (descriptor, script) in [
        ("raw(51)".to_owned(), "51"),
        (with_checksum("raw(51)"), "51"),
        (format!("combo({})", G[0]), &segwit),
        (format!("combo({LONG})"), &legacy),
        (format!("wpkh({})", G[0]), &segwit),
        (
            format!("wsh(and_v(v:pk({}),older(144)))", G[0]),
            &miniscript,
        ),
        (
            "addr(bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080)".to_owned(),
            &segwit,
        ),
    ] {
        assert_eq!(
            converted("generatetodescriptor", &format!("[3,\"{descriptor}\"]")),
            Ok(format!("[3,\"raw({script})\"]")),
        );
        assert_eq!(
            converted("generateblock", &format!("[\"{descriptor}\",[\"00\"]]")),
            Ok(format!("[\"raw({script})\",[\"00\"]]")),
        );
    }
    // The other parameters go as they are, and what is not given stays away.
    for (args, expected) in [
        (r#"[-1,"raw(51)",null]"#, r#"[-1,"raw(51)"]"#),
        (
            r#"[0,"raw(51)",18446744073709551615]"#,
            r#"[0,"raw(51)",18446744073709551615]"#,
        ),
        (
            r#"{"maxtries":1,"descriptor":"raw(51)","num_blocks":1}"#,
            r#"[1,"raw(51)",1]"#,
        ),
    ] {
        assert_eq!(
            converted("generatetodescriptor", args),
            Ok(expected.to_owned())
        );
    }
    assert_eq!(
        converted(
            "generateblock",
            r#"{"submit":false,"output":"raw(51)","transactions":["aa","bb"]}"#
        ),
        Ok(r#"["raw(51)",["aa","bb"],false]"#.to_owned())
    );
    // An address is taken as well.
    assert_eq!(
        converted(
            "generateblock",
            r#"["bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080",[]]"#
        ),
        Ok(format!(r#"["raw({segwit})",[]]"#))
    );
}

/// `core:test/functional/rpc_generate.py:111-120`, and the checks before the descriptor.
#[test]
fn what_cannot_be_mined_to_is_refused_as_core_refuses_it() {
    let ranged = format!("pkh({TPUB}/0/*)");
    let hardened = format!("pkh({TPUB}/0')");
    let multipath = format!("pkh({TPUB}/<0;1>)");
    for (descriptor, code, message) in [
        (
            ranged.as_str(),
            -8,
            "Ranged descriptor not accepted. Maybe pass through deriveaddresses first?",
        ),
        (
            hardened.as_str(),
            -5,
            "Cannot derive script without private keys",
        ),
        (multipath.as_str(), -8, "Multipath descriptor not accepted"),
    ] {
        assert_eq!(
            converted("generatetodescriptor", &format!("[1,\"{descriptor}\"]")),
            refused(code, message)
        );
        assert_eq!(
            converted("generateblock", &format!("[\"{descriptor}\",[]]")),
            refused(code, message)
        );
    }
    let unused = format!("unused({TPUB})");
    for (method, args) in [
        ("generatetodescriptor", format!("[1,\"{unused}\"]")),
        ("generateblock", format!("[\"{unused}\",[]]")),
    ] {
        let (code, message) = converted(method, &args).unwrap_err();
        assert_eq!(code, -1);
        assert!(message.starts_with("Internal bug detected: "));
    }
    // The text of the parser is the answer of one and not of the other.
    assert_eq!(
        converted("generatetodescriptor", "[1,\"1234\"]"),
        refused(-5, "'1234' is not a valid descriptor function")
    );
    for output in ["1234", "", "combo(1)", "raw()", "raw(5)"] {
        assert_eq!(
            converted("generateblock", &format!("[\"{output}\",[]]")),
            refused(-5, "Error: Invalid address or descriptor"),
            "{output}"
        );
    }
    for (args, code, message) in [
        ("[3000000000,\"a\"]", -1, "JSON integer out of range"),
        ("[1,\"a\",-1]", -1, "JSON integer out of range"),
    ] {
        assert_eq!(
            converted("generatetodescriptor", args),
            refused(code, message)
        );
    }
}
