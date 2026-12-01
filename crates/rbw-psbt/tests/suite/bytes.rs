//! PSBTs put together byte by byte, so that the tests state the layout themselves.

use rbw_keys::serialize::{write_bytes, write_length};
use rbw_keys::{Key, OutPoint, PubKey, Transaction, TxIn, TxOut, Txid};

/// A record with this whole key.
pub fn raw(key: &[u8], value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    write_bytes(&mut out, key);
    write_bytes(&mut out, value);
    out
}

/// A record of a type.
pub fn record(kind: u8, data: &[&[u8]], value: &[u8]) -> Vec<u8> {
    let mut key = vec![kind];
    for part in data {
        key.extend_from_slice(part);
    }
    raw(&key, value)
}

/// A map: its records and the separator.
pub fn map(records: &[Vec<u8>]) -> Vec<u8> {
    let mut out = records.concat();
    out.push(0);
    out
}

/// A PSBT: the magic bytes and the maps.
pub fn psbt(maps: &[Vec<u8>]) -> Vec<u8> {
    let mut out = b"psbt\xff".to_vec();
    for map in maps {
        out.extend_from_slice(map);
    }
    out
}

/// The length of a thing as a byte.
pub fn compact(len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    write_length(&mut out, len);
    out
}

/// The identifier every test input spends.
pub const TXID: Txid = Txid([0x55; 32]);

/// A transaction with one input that spends output 3 of [`TXID`], and one output.
pub fn transaction() -> Transaction {
    Transaction {
        version: 2,
        inputs: vec![TxIn {
            prevout: OutPoint {
                txid: TXID,
                index: 3,
            },
            sequence: 0xffff_fffd,
            ..TxIn::default()
        }],
        outputs: vec![TxOut {
            value: 1000,
            script_pub_key: vec![0x51].into(),
        }],
        lock_time: 7,
    }
}

/// The records of a global map of version 0 for [`transaction`].
pub fn global_v0() -> Vec<Vec<u8>> {
    vec![record(0, &[], &transaction().to_bytes_without_witness())]
}

/// The records of a global map of version 2, in Core's order.
pub fn global_v2(inputs: usize, outputs: usize) -> Vec<Vec<u8>> {
    vec![
        record(0x02, &[], &[2, 0, 0, 0]),
        record(0x04, &[], &compact(inputs)),
        record(0x05, &[], &compact(outputs)),
        record(0xfb, &[], &[2, 0, 0, 0]),
    ]
}

/// The records an input of version 2 has to have.
pub fn input_v2() -> Vec<Vec<u8>> {
    vec![record(0x0e, &[], &TXID.0), record(0x0f, &[], &[3, 0, 0, 0])]
}

/// The records an output of version 2 has to have.
pub fn output_v2() -> Vec<Vec<u8>> {
    vec![
        record(0x03, &[], &1000i64.to_le_bytes()),
        record(0x04, &[], &[0x51]),
    ]
}

/// A private key with this byte, 32 times.
pub fn key(byte: u8) -> Key {
    Key::from_slice(&[byte; 32], true).unwrap()
}

/// Its public key.
pub fn pub_key(byte: u8) -> PubKey {
    key(byte).pub_key()
}

/// Its public key in 65 bytes.
pub fn uncompressed(byte: u8) -> PubKey {
    Key::from_slice(&[byte; 32], false).unwrap().pub_key()
}

/// Its X coordinate.
pub fn x_only(byte: u8) -> [u8; 32] {
    pub_key(byte).as_bytes()[1..].try_into().unwrap()
}

/// 33 bytes that are no key: no point has this coordinate.
pub fn no_point() -> [u8; 33] {
    let mut bytes = [0xff; 33];
    bytes[0] = 2;
    assert!(!PubKey::from_slice(&bytes).is_fully_valid());
    bytes
}

/// A signature with a hash type.
pub fn signature(byte: u8) -> Vec<u8> {
    let mut signature = key(byte).sign(&[byte; 32]).unwrap();
    signature.push(1);
    signature
}
