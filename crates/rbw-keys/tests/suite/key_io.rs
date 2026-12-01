//! `core:src/test/key_io_tests.cpp`, test by test, and the texts and locations of errors that
//! `core:test/functional/rpc_validateaddress.py` and `core:test/functional/rpc_invalid_address_message.py` expect of
//! `DecodeDestination`.

use rbw_coreutil::hex_str;
use rbw_keys::key_io::{
    DestinationError, decode_destination, decode_secret, encode_destination, encode_secret,
    is_valid_destination_string,
};
use rbw_keys::params::{MAIN, REGTEST, SIGNET, TESTNET, TESTNET4};
use rbw_keys::{
    AddressParams, Destination, Key, Script, extract_destination, is_valid_destination,
    script_for_destination,
};

use crate::vectors::{elements, hex, load, text};

fn chain(metadata: &rbw_json::Value) -> &'static AddressParams {
    AddressParams::by_chain_name(text(metadata.find_value("chain"))).expect("a chain")
}

fn flip_case(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_ascii_lowercase() {
                c.to_ascii_uppercase()
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect()
}

#[test]
fn key_io_valid_parse() {
    let tests = load("key_io_valid.json");
    assert_eq!(tests.len(), 70);
    for (i, test) in elements(&tests).iter().enumerate() {
        let encoded = text(test.at(0));
        let payload = hex(text(test.at(1)));
        let metadata = test.at(2);
        let params = chain(metadata);
        if metadata.find_value("isPrivkey").get_bool().unwrap() {
            let compressed = metadata.find_value("isCompressed").get_bool().unwrap();
            let key = decode_secret(encoded, params).expect("a private key");
            assert_eq!(key.is_compressed(), compressed, "{i}");
            assert!(key.expose_secret().as_slice() == payload, "{i}");
            // "Private key must be invalid public key"
            assert!(decode_destination(encoded, params).is_err(), "{i}");
        } else {
            let destination = decode_destination(encoded, params).expect("an address");
            assert!(is_valid_destination(&destination), "{i}");
            assert_eq!(
                hex_str(script_for_destination(&destination).as_bytes()),
                text(test.at(1)),
                "{i}"
            );
            let try_case_flip = metadata.find_value("tryCaseFlip");
            let try_case_flip = !try_case_flip.is_null() && try_case_flip.get_bool().unwrap();
            let flipped = flip_case(encoded);
            let destination = decode_destination(&flipped, params);
            assert_eq!(destination.is_ok(), try_case_flip, "{i}");
            assert_eq!(
                is_valid_destination_string(&flipped, params),
                try_case_flip,
                "{i}"
            );
            if let Ok(destination) = destination {
                assert!(
                    script_for_destination(&destination).as_bytes() == payload,
                    "{i}"
                );
            }
            // "Public key must be invalid private key"
            assert!(decode_secret(encoded, params).is_none(), "{i}");
        }
    }
}

#[test]
fn key_io_valid_gen() {
    for (i, test) in elements(&load("key_io_valid.json")).iter().enumerate() {
        let encoded = text(test.at(0));
        let payload = hex(text(test.at(1)));
        let metadata = test.at(2);
        let params = chain(metadata);
        if metadata.find_value("isPrivkey").get_bool().unwrap() {
            let compressed = metadata.find_value("isCompressed").get_bool().unwrap();
            let key = Key::from_slice(&payload, compressed).expect("a key");
            assert_eq!(encode_secret(&key, params).expose(), encoded, "{i}");
        } else {
            let (found, destination) = extract_destination(&Script::from(payload));
            assert!(found, "{i}");
            assert_eq!(encode_destination(&destination, params), encoded, "{i}");
        }
    }
}

#[test]
fn key_io_invalid() {
    let tests = load("key_io_invalid.json");
    assert_eq!(tests.len(), 70);
    for (i, test) in elements(&tests).iter().enumerate() {
        let encoded = text(test.at(0));
        for params in [&MAIN, &TESTNET, &TESTNET4, &SIGNET, &REGTEST] {
            assert!(decode_destination(encoded, params).is_err(), "{i}");
            assert!(!is_valid_destination_string(encoded, params), "{i}");
            assert!(decode_secret(encoded, params).is_none(), "{i}");
        }
    }
}

/// `INVALID_DATA` of `core:test/functional/rpc_validateaddress.py:11-128`.
const MAIN_INVALID: [(&str, &str, &[usize]); 26] = [
    (
        "tc1qw508d6qejxtdg4y5r3zarvary0c5xw7kg3g4ty",
        "Invalid or unsupported Segwit (Bech32) or Base58 encoding.",
        &[],
    ),
    (
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5",
        "Invalid Bech32 checksum",
        &[41],
    ),
    (
        "BC13W508D6QEJXTDG4Y5R3ZARVARY0C5XW7KN40WF2",
        "Version 1+ witness address must use Bech32m checksum",
        &[],
    ),
    (
        "bc1rw5uspcuh",
        "Version 1+ witness address must use Bech32m checksum",
        &[],
    ),
    (
        "bc10w508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kw5rljs90",
        "Version 1+ witness address must use Bech32m checksum",
        &[],
    ),
    (
        "BC1QR508D6QEJXTDG4Y5R3ZARVARYV98GJ9P",
        "Invalid Bech32 v0 address program size (16 bytes), per BIP141",
        &[],
    ),
    (
        "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sL5k7",
        "Invalid or unsupported Segwit (Bech32) or Base58 encoding.",
        &[],
    ),
    (
        "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3t4",
        "Invalid character or mixed case",
        &[40],
    ),
    (
        "bc1zw508d6qejxtdg4y5r3zarvaryvqyzf3du",
        "Version 1+ witness address must use Bech32m checksum",
        &[],
    ),
    (
        "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3pjxtptv",
        "Invalid or unsupported Segwit (Bech32) or Base58 encoding.",
        &[],
    ),
    ("bc1gmk9yu", "Empty Bech32 data section", &[]),
    (
        "tc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq5zuyut",
        "Invalid or unsupported Segwit (Bech32) or Base58 encoding.",
        &[],
    ),
    (
        "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd",
        "Version 1+ witness address must use Bech32m checksum",
        &[],
    ),
    (
        "tb1z0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqglt7rf",
        "Invalid or unsupported Segwit (Bech32) or Base58 encoding.",
        &[],
    ),
    (
        "BC1S0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ54WELL",
        "Version 1+ witness address must use Bech32m checksum",
        &[],
    ),
    (
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh",
        "Version 0 witness address must use Bech32 checksum",
        &[],
    ),
    (
        "tb1q0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq24jc47",
        "Invalid or unsupported Segwit (Bech32) or Base58 encoding.",
        &[],
    ),
    (
        "bc1p38j9r5y49hruaue7wxjce0updqjuyyx0kh56v8s25huc6995vvpql3jow4",
        "Invalid Base 32 character",
        &[59],
    ),
    (
        "BC130XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ7ZWS8R",
        "Invalid Bech32 address witness version",
        &[],
    ),
    (
        "bc1pw5dgrnzv",
        "Invalid Bech32 address program size (1 byte)",
        &[],
    ),
    (
        "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v8n0nx0muaewav253zgeav",
        "Invalid Bech32 address program size (41 bytes)",
        &[],
    ),
    (
        "BC1QR508D6QEJXTDG4Y5R3ZARVARYV98GJ9P",
        "Invalid Bech32 v0 address program size (16 bytes), per BIP141",
        &[],
    ),
    (
        "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq47Zagq",
        "Invalid or unsupported Segwit (Bech32) or Base58 encoding.",
        &[],
    ),
    (
        "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v07qwwzcrf",
        "Invalid padding in Bech32 data section",
        &[],
    ),
    (
        "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vpggkg4j",
        "Invalid or unsupported Segwit (Bech32) or Base58 encoding.",
        &[],
    ),
    ("bc1gmk9yu", "Empty Bech32 data section", &[]),
];

/// `VALID_DATA` of `core:test/functional/rpc_validateaddress.py:129-174`.
const MAIN_VALID: [(&str, &str); 9] = [
    (
        "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
        "0014751e76e8199196d454941c45d1b3a323f1433bd6",
    ),
    (
        "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3",
        "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262",
    ),
    (
        "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y",
        "5128751e76e8199196d454941c45d1b3a323f1433bd6751e76e8199196d454941c45d1b3a323f1433bd6",
    ),
    ("BC1SW50QGDZ25J", "6002751e"),
    (
        "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs",
        "5210751e76e8199196d454941c45d1b3a323",
    ),
    (
        "bc1qqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvses5wp4dt",
        "0020000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433",
    ),
    (
        "bc1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvses7epu4h",
        "5120000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433",
    ),
    (
        "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
        "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    ),
    ("bc1pfeessrawgf", "51024e73"),
];

/// What `test_validateaddress` of `core:test/functional/rpc_invalid_address_message.py:63-96` expects on regtest.
const REGTEST_INVALID: [(&str, &str, &[usize]); 19] = [
    (
        "bcrt1s0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v8n0nx0muaewav25430mtr",
        "Invalid Bech32 address program size (41 bytes)",
        &[],
    ),
    (
        "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7k7grplx",
        "Invalid or unsupported Segwit (Bech32) or Base58 encoding.",
        &[],
    ),
    (
        "bcrt1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqdmchcc",
        "Version 1+ witness address must use Bech32m checksum",
        &[],
    ),
    (
        "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7k35mrzd",
        "Version 0 witness address must use Bech32 checksum",
        &[],
    ),
    (
        "bcrt130xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqynjegk",
        "Invalid Bech32 address witness version",
        &[],
    ),
    (
        "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kqqq5k3my",
        "Invalid Bech32 v0 address program size (21 bytes), per BIP141",
        &[],
    ),
    (
        "bcrt1q049edschfnwystcqnsvyfpj23mpsg3jcedq9xv049edschfnwystcqnsvyfpj23mpsg3jcedq9xv049edschfnwystcqnsvyfpj23m",
        "Bech32 string too long",
        &[90],
    ),
    (
        "bcrt1q049edschfnwystcqnsvyfpj23mpsg3jcedq9xv",
        "Invalid Bech32 checksum",
        &[9],
    ),
    (
        "bcrt1qax9suht3qv95sw33xavx8crpxduefdrsvgsklu",
        "Invalid Bech32 checksum",
        &[22, 43],
    ),
    (
        "BCRT1QPLMTZKC2XHARPPZDLNPAQL78RSHJ68U32RAH7R",
        "Invalid Bech32 checksum",
        &[38],
    ),
    (
        "bcrtq049ldschfnwystcqnsvyfpj23mpsg3jcedq9xv",
        "Missing separator",
        &[],
    ),
    (
        "bcrt1q04oldschfnwystcqnsvyfpj23mpsg3jcedq9xv",
        "Invalid Base 32 character",
        &[8],
    ),
    (
        "bcrt1qdg3myrgvzw7ml8q0ejxhlkyxn7vl9r56yzkfgvzclrf4hkpx9yfqhpsuks",
        "Invalid Bech32 checksum",
        &[19, 30],
    ),
    (
        "bcrt1ptmp74ayg7p24uslctssvjm06q5phz4yrxucgnv",
        "Invalid Bech32 checksum",
        &[5],
    ),
    (
        "17VZNX1SN5NtKa8UQFxwQbFeFc3iqRYhem",
        "Invalid or unsupported Base58-encoded address.",
        &[],
    ),
    (
        "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJJfn",
        "Invalid checksum or length of Base58 address (P2PKH or P2SH)",
        &[],
    ),
    (
        "2VKf7XKMrp4bVNVmuRbyCewkP8FhGLP2E54LHDPakr9Sq5mtU2",
        "Invalid checksum or length of Base58 address (P2PKH or P2SH)",
        &[],
    ),
    (
        "asfah14i8fajz0123f",
        "Invalid or unsupported Segwit (Bech32) or Base58 encoding.",
        &[],
    ),
    (
        "1q049ldschfnwystcqnsvyfpj23mpsg3jcedq9xv",
        "Invalid or unsupported Segwit (Bech32) or Base58 encoding.",
        &[],
    ),
];

/// The valid ones of the same.
const REGTEST_VALID: [&str; 5] = [
    "bcrt1qtmp74ayg7p24uslctssvjm06q5phz4yrxucgnv",
    "bcrt1p424qxxyd0r",
    "BCRT1QPLMTZKC2XHARPPZDLNPAQL78RSHJ68U33RAH7R",
    "bcrt1qdg3myrgvzw7ml9q0ejxhlkyxm7vl9r56yzkfgvzclrf4hkpx9yfqhpsuks",
    "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn",
];

fn check_invalid(cases: &[(&str, &str, &[usize])], params: &AddressParams) {
    for (address, message, locations) in cases {
        let error = decode_destination(address, params).unwrap_err();
        assert_eq!(error.message, *message);
        // `validateaddress` gives an empty list when Core has not set any.
        assert_eq!(error.locations.unwrap_or_default(), *locations, "{message}");
    }
}

#[test]
fn rpc_validateaddress() {
    check_invalid(&MAIN_INVALID, &MAIN);
    for (address, script) in MAIN_VALID {
        let destination = decode_destination(address, &MAIN).expect("valid");
        assert_eq!(
            hex_str(script_for_destination(&destination).as_bytes()),
            script
        );
        assert!(encode_destination(&destination, &MAIN).eq_ignore_ascii_case(address));
    }
}

#[test]
fn rpc_invalid_address_message() {
    check_invalid(&REGTEST_INVALID, &REGTEST);
    for address in REGTEST_VALID {
        assert!(is_valid_destination_string(address, &REGTEST));
    }
}

// The rest is ours.

#[test]
fn addresses_for_another_network() {
    // A prefix that begins with this network's is taken for bech32, and then is another (`core:src/key_io.cpp:139-142`).
    // With an `l`, which base58 has not.
    let destination = Destination::WitnessV0KeyHash([0xff; 20]);
    let regtest = encode_destination(&destination, &REGTEST);
    assert!(regtest.starts_with("bcrt1"));
    assert_eq!(
        decode_destination(&regtest, &MAIN),
        Err(DestinationError {
            message:
                "Invalid or unsupported prefix for Segwit (Bech32) address (expected bc, got bcrt)."
                    .to_owned(),
            locations: None,
        })
    );
    // And one that does not is read as base58.
    for (address, params) in [
        (encode_destination(&destination, &MAIN), &REGTEST),
        (encode_destination(&destination, &MAIN), &TESTNET),
        (encode_destination(&destination, &TESTNET), &MAIN),
    ] {
        assert_eq!(
            decode_destination(&address, params).unwrap_err().message,
            "Invalid or unsupported Segwit (Bech32) or Base58 encoding."
        );
    }
    let legacy = encode_destination(&Destination::PubKeyHash([7; 20]), &MAIN);
    for params in [&TESTNET, &TESTNET4, &SIGNET, &REGTEST] {
        assert_eq!(
            decode_destination(&legacy, params).unwrap_err().message,
            "Invalid or unsupported Base58-encoded address."
        );
    }
    // The four test networks have one base58 prefix each for the two kinds, and three have one bech32 prefix.
    for a in [&TESTNET, &TESTNET4, &SIGNET, &REGTEST] {
        for b in [&TESTNET, &TESTNET4, &SIGNET, &REGTEST] {
            for destination in [
                Destination::PubKeyHash([1; 20]),
                Destination::ScriptHash([2; 20]),
            ] {
                let address = encode_destination(&destination, a);
                assert!(decode_destination(&address, b) == Ok(destination));
            }
        }
    }
}

#[test]
fn lengths_of_base58_addresses() {
    // `core:src/key_io.cpp:94-129`: the prefix is right and the length is not.
    use rbw_keys::base58::encode_base58_check;
    let address = |prefix: u8, len: usize| {
        let mut data = vec![prefix];
        data.resize(len + 1, 1);
        encode_base58_check(&data)
    };
    for prefix in [MAIN.pubkey_address, MAIN.script_address] {
        assert!(decode_destination(address(prefix, 20), &MAIN).is_ok());
        for len in [0, 1, 19] {
            assert_eq!(
                decode_destination(address(prefix, len), &MAIN)
                    .unwrap_err()
                    .message,
                "Invalid length for Base58 address (P2PKH or P2SH)",
                "{len}"
            );
        }
        for len in [21, 22, 40] {
            assert_eq!(
                decode_destination(address(prefix, len), &MAIN)
                    .unwrap_err()
                    .message,
                "Invalid checksum or length of Base58 address (P2PKH or P2SH)",
                "{len}"
            );
        }
    }
    assert_eq!(
        decode_destination("", &MAIN).unwrap_err().message,
        "Invalid checksum or length of Base58 address (P2PKH or P2SH)"
    );
    // A checksum of nothing.
    assert_eq!(
        decode_destination(encode_base58_check(&[]), &MAIN)
            .unwrap_err()
            .message,
        "Invalid or unsupported Base58-encoded address."
    );
}

#[test]
fn private_keys_of_other_lengths() {
    use rbw_keys::base58::encode_base58_check;
    let body = [3u8; 32];
    let wif = |prefix: u8, tail: &[u8]| {
        let mut data = vec![prefix];
        data.extend_from_slice(&body);
        data.extend_from_slice(tail);
        encode_base58_check(&data)
    };
    let prefix = MAIN.secret_key;
    assert!(
        !decode_secret(wif(prefix, &[]), &MAIN)
            .unwrap()
            .is_compressed()
    );
    assert!(
        decode_secret(wif(prefix, &[1]), &MAIN)
            .unwrap()
            .is_compressed()
    );
    for tail in [[0].as_slice(), &[2], &[1, 1]] {
        assert!(decode_secret(wif(prefix, tail), &MAIN).is_none());
    }
    assert!(decode_secret(wif(prefix, &[1]), &REGTEST).is_none());
    // Bytes that are no key.
    let mut zero = vec![prefix];
    zero.extend_from_slice(&[0; 32]);
    assert!(decode_secret(encode_base58_check(&zero), &MAIN).is_none());
}

#[test]
fn what_has_no_address() {
    let key = Key::from_slice(&[1; 32], true).unwrap().pub_key();
    for destination in [
        Destination::default(),
        Destination::None(Script::new().int(5)),
        Destination::PubKey(key),
    ] {
        assert_eq!(encode_destination(&destination, &MAIN), "");
        assert!(!is_valid_destination(&destination));
    }
}
