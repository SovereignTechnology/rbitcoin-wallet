//! `core:src/test/transaction_tests.cpp` as far as it is about serialization: `tx_valid` and `tx_invalid` as round trips,
//! `basic_transaction_tests` and `getvalueout_out_of_range_throws`; and `decoderawtransaction_tests` of
//! `core:test/functional/rpc_rawtransaction.py:447-466`.

use rbw_coreutil::hex_str;
use rbw_keys::amount::MAX_MONEY;
use rbw_keys::hash::hash256;
use rbw_keys::serialize::Reader;
use rbw_keys::transaction::{decode_hex_tx, decode_tx, encode_hex_tx};
use rbw_keys::{Script, Transaction, TxOut};

use crate::vectors::{elements, hex, load, text};

/// `core:src/test/transaction_tests.cpp:381`, less its last byte (`:382`).
const REAL_TRANSACTION: &str = "01000000016bff7fcd4f8565ef406dd5d63d4ff94f318fe82027fd4dc451b04474019f74b4000000008c493046022100da0dc6aecefe1e06efdf05773757deb168820930e3b0d03f46f5fcf150bf990c022100d25b5c87040076e4f253f8262e763e2dd51e7ff0be157727c4bc42807f17bd39014104e6c26ef67dc610d2cd192484789a6cf9aea9930b944b7e2db5342b9d9e5b9ff79aff9a2ee1978dd7fd01dfc522ee02283d3b06a9d03acf8096968d7dbb0f9178ffffffff028ba7940e000000001976a914badeecfdef0507247fc8f74241d73bc039972d7b88ac4094a802000000001976a914c10932483fec93ed51f5fe95e72559f2cc7043f988ac00000000";

fn round_trips(name: &str) -> usize {
    let mut count = 0;
    let mut with_witness = 0;
    for (i, test) in elements(&load(name)).iter().enumerate() {
        if !test.at(0).is_array() {
            continue;
        }
        let encoded = text(test.at(1));
        let bytes = hex(encoded);
        let mut reader = Reader::new(&bytes);
        let transaction = Transaction::unserialize(&mut reader, true).unwrap();
        assert!(reader.is_empty(), "{i}");
        assert!(transaction.to_bytes() == bytes, "{i}");
        assert_eq!(transaction.total_size(), bytes.len());
        assert_eq!(transaction.wtxid().0, hash256(&bytes));
        let stripped = transaction.to_bytes_without_witness();
        assert_eq!(transaction.txid().0, hash256(&stripped));
        assert_eq!(transaction.has_witness(), stripped != bytes);
        with_witness += usize::from(transaction.has_witness());

        let again = Transaction::unserialize(&mut Reader::new(&stripped), false).unwrap();
        assert!(again.equals(&transaction, true, false));
        assert_eq!(again == transaction, !transaction.has_witness());

        // Whichever way `DecodeTx` reads them, they are written back as they were.
        assert!(decode_tx(&bytes, false, true).as_ref() == Some(&transaction));
        for (no_witness, witness) in [(true, true), (true, false)] {
            if let Some(decoded) = decode_hex_tx(encoded, no_witness, witness) {
                assert!(decoded.to_bytes() == bytes, "{i}");
            } else {
                assert!(!witness, "{i}");
            }
        }
        for len in 0..bytes.len() {
            assert!(
                Transaction::unserialize(&mut Reader::new(&bytes[..len]), true).is_err(),
                "{i} {len}"
            );
        }
        let mut longer = bytes;
        longer.push(0);
        assert!(decode_tx(&longer, false, true).is_none());
        count += 1;
    }
    assert!(with_witness > 0);
    count
}

#[test]
fn tx_valid() {
    assert_eq!(round_trips("tx_valid.json"), 121);
}

#[test]
fn tx_invalid() {
    assert_eq!(round_trips("tx_invalid.json"), 93);
}

#[test]
fn basic_transaction_tests() {
    let transaction = decode_hex_tx(REAL_TRANSACTION, true, true).unwrap();
    assert_eq!(
        transaction.txid().to_string(),
        "e2769b09e784f32f62ef849763d4f45b98e07ba658647343b915ff832b110436"
    );
    assert_eq!(encode_hex_tx(&transaction), REAL_TRANSACTION);
    assert!(!transaction.is_coin_base());
}

#[test]
fn getvalueout_out_of_range() {
    let transaction = Transaction {
        outputs: vec![TxOut {
            value: MAX_MONEY + 1,
            script_pub_key: Script::new().int(1),
        }],
        ..Transaction::default()
    };
    let error = transaction.value_out().unwrap_err();
    assert_eq!(error.to_string(), "GetValueOut: value out of range");
}

#[test]
fn decoderawtransaction() {
    // "witness transaction"
    let encoded = "010000000001010000000000000072c1a6a246ae63f74f931e8365e15a089c68d61900000000000000000000ffffffff0100e1f50500000000000102616100000000";
    let transaction = decode_hex_tx(encoded, false, true).unwrap();
    assert_eq!(transaction.outputs[0].value, 100_000_000);
    assert!(decode_hex_tx(encoded, true, false).is_none());
    // "non-witness transaction"
    let encoded = "01000000010000000000000072c1a6a246ae63f74f931e8365e15a089c68d61900000000000000000000ffffffff0100e1f505000000000000000000";
    let transaction = decode_hex_tx(encoded, true, false).unwrap();
    assert_eq!(transaction.outputs[0].value, 100_000_000);
    // "known ambiguous transaction in the chain"
    let coinbase = "03c68708046ff8415c622f4254432e434f4d2ffabe6d6de1965d02c68f928e5b244ab1965115a36f56eb997633c7f690124bbf43644e23080000000ca3d3af6d005a65ff0200fd00000000";
    let encoded = format!(
        "{}{coinbase}{}",
        "020000000001010000000000000000000000000000000000000000000000000000000000000000ffffffff4b",
        "ffffffff03f4c1fb4b0000000016001497cfc76442fe717f2a3f0cc9c175f7561b6619970000000000000000266a24aa21a9ed957d1036a80343e0d1b659497e1b48a38ebe876a056d45965fac4a85cda84e1900000000000000002952534b424c4f434b3a8e092581ab01986cbadc84f4b43f4fa4bb9e7a2e2a0caf9b7cf64d939028e22c0120000000000000000000000000000000000000000000000000000000000000000000000000"
    );
    let transaction = decode_hex_tx(&encoded, true, true).unwrap();
    assert!(decode_hex_tx(&encoded, false, true).as_ref() == Some(&transaction));
    assert!(decode_hex_tx(&encoded, true, false).is_none());
    assert_eq!(
        hex_str(transaction.inputs[0].script_sig.as_bytes()),
        coinbase
    );
    assert!(transaction.is_coin_base());
}

#[test]
fn texts_that_are_no_transaction() {
    for text in ["", "0", "zz", " 00", "00 ", "0x00", "02000000"] {
        assert!(decode_hex_tx(text, true, true).is_none(), "{text:?}");
    }
    assert!(decode_hex_tx(&REAL_TRANSACTION.to_uppercase(), true, true).is_some());
}
