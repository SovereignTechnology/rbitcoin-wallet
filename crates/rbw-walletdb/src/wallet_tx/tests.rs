use rbw_coreutil::try_parse_hex;

use super::*;
use crate::testing::{Random, probes, transaction, wallet_tx};

#[test]
fn round_trip() {
    let mut random = Random::new(1);
    for _ in 0..300 {
        let tx = wallet_tx(&mut random);
        assert_eq!(WalletTx::decode(&tx.encode()), Ok(tx));
    }
}

/// The records of the probes' Core 32.1, whose transactions were not kept: what follows them, behind one of our own.
#[test]
fn cores_records_come_back_byte_for_byte() {
    let probes = probes();
    let mut random = Random::new(2);
    let (mut confirmed, mut inactive, mut other) = (0, 0, 0);
    for file in [
        "file_w_hot",
        "file_w_enc",
        "file_w_reuse",
        "file_w_restored",
    ] {
        for trailer in probes.find_value(file).find_value("tx_trailers").values() {
            let hex = trailer.find_value("trailer_hex").get_str().expect("hex");
            let mut value = Vec::new();
            transaction(&mut random, true).serialize(&mut value, true);
            value.extend(try_parse_hex(hex).expect("hex"));
            let tx = WalletTx::decode(&value).expect("Core's");
            assert_eq!(tx.encode(), value);
            assert!(tx.order_pos >= 0 && tx.time_received > 1_700_000_000);
            match tx.state {
                TxState::Confirmed { .. } => confirmed += 1,
                TxState::Inactive { .. } => inactive += 1,
                _ => other += 1,
            }
        }
    }
    // As many as the probes measured: 12, 3, 2 and 12.
    assert_eq!((confirmed, inactive, other), (27, 2, 0));
}

/// A whole record, written out from `core:src/wallet/transaction.h:273-304`.
#[test]
fn the_bytes_of_a_record() {
    let mut random = Random::new(3);
    let mut tx = WalletTx::new(
        transaction(&mut random, false),
        TxState::BlockConflicted {
            block: BlockHash([0x77; 32]),
            height: 5,
        },
    );
    tx.comment = Some(b"hi".to_vec());
    tx.comment_to = Some(b"you".to_vec());
    tx.replaces = Some(Txid::from_hex(&"0f".repeat(32)).unwrap());
    tx.messages = vec![b"m".to_vec()];
    tx.payment_requests = vec![b"p".to_vec()];
    tx.order_pos = 12;
    tx.time_received = 0x0102_0304;
    tx.time_smart = 99;
    let mut expected = tx.tx().to_bytes();
    expected.extend([0x77; 32]);
    expected.extend(b"\x00\xff\xff\xff\xff\x00");
    expected.extend(b"\x06\x07comment\x02hi\x0bfromaccount\x00\x01n\x0212");
    expected.extend(b"\x0dreplaces_txid\x40");
    expected.extend("0f".repeat(32).as_bytes());
    expected.extend(b"\x09timesmart\x0299\x02to\x03you");
    expected.extend(b"\x02\x07Message\x01m\x0ePaymentRequest\x01p");
    expected.extend(b"\x00\x00\x00\x00\x04\x03\x02\x01\x00\x00");
    assert_eq!(tx.encode(), expected);
    // The height is not stored.
    tx.state = TxState::BlockConflicted {
        block: BlockHash([0x77; 32]),
        height: -1,
    };
    assert_eq!(WalletTx::decode(&expected), Ok(tx));
}

/// `TxStateInterpretSerialized` at each of its borders.
#[test]
fn states() {
    let some = BlockHash([2; 32]);
    let cases = [
        (BlockHash::ZERO, 0, TxState::Inactive { abandoned: false }),
        (BlockHash::ONE, -1, TxState::Inactive { abandoned: true }),
        (
            some,
            0,
            TxState::Confirmed {
                block: some,
                height: -1,
                position: 0,
            },
        ),
        (
            some,
            i32::MAX,
            TxState::Confirmed {
                block: some,
                height: -1,
                position: i32::MAX,
            },
        ),
        (
            some,
            -1,
            TxState::BlockConflicted {
                block: some,
                height: -1,
            },
        ),
    ];
    for (block, index, state) in cases {
        assert_eq!(TxState::from_stored(block, index), state);
        assert_eq!(state.stored(), (block, index));
    }
    for (block, index) in [
        (BlockHash::ZERO, 1),
        (BlockHash::ZERO, -1),
        (BlockHash::ONE, 0),
        (BlockHash::ONE, 5),
        (some, -2),
        (some, i32::MIN),
    ] {
        let state = TxState::Unrecognized { block, index };
        assert_eq!(TxState::from_stored(block, index), state);
        assert_eq!(state.stored(), (block, index), "WF-064");
    }
    assert_eq!(TxState::InMempool.stored(), (BlockHash::ZERO, 0));
    assert_eq!(
        BlockHash::ONE.to_string(),
        format!("{}1", "0".repeat(63)),
        "shown reversed"
    );
}

/// What older versions wrote, and what an `std::map` and a C++ conversion make of it.
#[test]
fn old_and_odd_fields() {
    let mut random = Random::new(4);
    let body = transaction(&mut random, false).to_bytes();
    let record = |branch: &[u8], previous: &[u8], strings: &[u8], messages: &[u8]| {
        [
            &body[..],
            &[0; 32],
            branch,
            &[0; 4],
            previous,
            strings,
            messages,
            b"\x01\x00\x00\x00\x05\x00\x00\x00\x01\x01",
        ]
        .concat()
    };
    let read = |strings: &[u8], messages: &[u8]| {
        WalletTx::decode(&record(b"\x00", b"\x00", strings, messages))
    };
    let plain = read(b"\x00", b"\x00").expect("reads");
    assert_eq!((plain.time_received, plain.order_pos), (5, -1));

    // A merkle branch and an earlier transaction, read and dropped.
    let previous = [b"\x01", &body[..], &[1; 32], b"\x01", &[2; 32], &[0; 4]].concat();
    let branch = [&b"\x02"[..], &[3; 64]].concat();
    let old = WalletTx::decode(&record(&branch, &previous, b"\x00", b"\x00"));
    assert_eq!(old, Ok(plain.clone()));

    // `spent` is dropped, the first of two values counts, and a number is what `atoi` makes of it.
    let tx = read(b"\x02\x05spent\x02ab\x0bfromaccount\x01x", b"\x00").expect("reads");
    assert_eq!(tx, plain);
    let tx = read(b"\x02\x01n\x017\x01n\x018", b"\x00").expect("reads");
    assert_eq!(tx.order_pos, 7);
    let tx = read(b"\x01\x01n\x04 -5x", b"\x00").expect("reads");
    assert_eq!(tx.order_pos, -5);
    let tx = read(b"\x01\x01n\x00", b"\x00").expect("reads");
    assert_eq!(tx.order_pos, 0);
    let tx = read(b"\x01\x09timesmart\x0a4294967297", b"\x00").expect("reads");
    assert_eq!(tx.time_smart, 1, "to 32 bits");
    let tx = read(b"\x01\x0dreplaces_txid\x03abc", b"\x00").expect("reads");
    assert_eq!(tx.replaces, None, "not 64 digits");

    assert_eq!(
        read(b"\x01\x05other\x00", b"\x00"),
        Err(DecodeError::Rule(
            "Unexpected value in CWalletTx strings value map"
        ))
    );
    assert_eq!(
        read(b"\x00", b"\x01\x05Other\x00"),
        Err(DecodeError::Rule(
            "Unknown type in CWalletTx messages and requests vector"
        ))
    );
    let longer = [&record(b"\x00", b"\x00", b"\x00", b"\x00")[..], b"\x00"].concat();
    assert_eq!(WalletTx::decode(&longer), Err(DecodeError::Trailing));
}

/// Witness variants of one transaction: with a witness of `len` bytes, or without one.
fn variant(tx: &Transaction, len: usize, byte: u8) -> Transaction {
    let mut tx = tx.clone();
    for input in &mut tx.inputs {
        input.witness = if len == 0 {
            Vec::new()
        } else {
            vec![vec![byte; len]]
        };
    }
    tx
}

#[test]
fn variants() {
    let mut random = Random::new(5);
    let base = transaction(&mut random, false);
    let mut tx = WalletTx::new(base.clone(), TxState::Inactive { abandoned: false });
    assert_eq!(tx.add_variant(base.clone()), Ok(false));
    let heavy = variant(&base, 80, 1);
    let light = variant(&base, 40, 1);
    assert_eq!(tx.add_variant(heavy.clone()), Ok(true));
    assert_eq!(tx.add_variant(heavy.clone()), Ok(false));
    assert_eq!(tx.add_variant(light.clone()), Ok(true));
    assert_eq!(
        tx.add_variant(transaction(&mut random, false)),
        Err(NotAVariant)
    );
    assert_eq!(tx.wtxid(), base.wtxid(), "adding changes nothing else");
    assert_eq!(tx.variants().len(), 3);

    // A witness before none, then the least weight.
    assert!(tx.recompute_canonical());
    assert_eq!((tx.wtxid(), tx.tx()), (light.wtxid(), &light));
    assert!(!tx.recompute_canonical());
    assert_eq!(tx.variants().len(), 3);

    // What a block confirmed is set by hand.
    assert!(tx.set_canonical(heavy.wtxid()));
    assert_eq!(tx.tx(), &heavy);
    assert!(tx.set_canonical(heavy.wtxid()));
    assert!(!tx.set_canonical(Wtxid([9; 32])));
    assert_eq!(tx.variants().len(), 3);

    // Of the same weight, the lowest identifier.
    let mut tx = WalletTx::new(base.clone(), TxState::Inactive { abandoned: false });
    let mut same: Vec<_> = (0..8).map(|b| variant(&base, 40, b)).collect();
    for one in &same {
        assert_eq!(tx.add_variant(one.clone()), Ok(true));
    }
    assert!(tx.recompute_canonical());
    same.sort_by_key(Transaction::wtxid);
    assert_eq!(tx.wtxid(), same[0].wtxid());
    let keys: Vec<_> = tx.variants().into_keys().collect();
    assert!(keys.is_sorted());

    // Without any witness the least weight is of one size; nothing changes.
    let mut tx = WalletTx::new(base.clone(), TxState::Inactive { abandoned: false });
    assert!(!tx.recompute_canonical());
    assert_eq!(format!("{tx:?}"), "WalletTx(<redacted>)");
}

/// Three times the size without witnesses and the size with: a heavier script is not made up for by a lighter witness.
#[test]
fn weights() {
    let mut random = Random::new(6);
    let base = transaction(&mut random, false);
    let size = base.to_bytes().len();
    assert_eq!(weight(&base), 4 * size);
    let with = variant(&base, 10, 1);
    // The marker, the flag, and per input a count, a length and the bytes.
    assert_eq!(weight(&with), 4 * size + 2 + base.inputs.len() * 12);
}
