//! A second statement of how Core writes a PSBT that it read: the records of each map, sorted and with what Core drops left
//! out. It works on the bytes and uses nothing of the crate, and nothing of `rbw-keys` but hashes and transactions.
//!
//! It takes a valid PSBT and checks nothing.

use rbw_keys::hash::hash160;
use rbw_keys::serialize::{Reader, write_bytes};
use rbw_keys::transaction::Transaction;

/// The types of records in the order Core writes them (`core:src/psbt.h:1274-1336`).
const GLOBAL: [u8; 9] = [0, 1, 2, 3, 4, 5, 6, 0xfb, 0xfc];
/// For an input (`core:src/psbt.h:360-554`).
const INPUT: [u8; 28] = [
    0, 1, 2, 3, 4, 5, 6, 0x0a, 0x0b, 0x0c, 0x0d, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x1a, 0x1b,
    0x1c, 7, 8, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0xfc,
];
/// For an output: the proprietary records come in the middle (`core:src/psbt.h:984-1061`).
const OUTPUT: [u8; 10] = [0, 1, 2, 3, 4, 0xfc, 5, 6, 7, 8];
/// What an input with a final script or witness is written without.
const PARTIAL: [u8; 18] = [
    2, 3, 4, 5, 6, 0x0a, 0x0b, 0x0c, 0x0d, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x1a, 0x1b, 0x1c,
];

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Global,
    Input,
    Output,
}

/// A record: its key and its value.
pub type Record = (Vec<u8>, Vec<u8>);

/// The maps of a PSBT.
pub fn maps(raw: &[u8]) -> Vec<Vec<Record>> {
    let mut reader = Reader::new(&raw[5..]);
    let mut maps = Vec::new();
    let mut map = Vec::new();
    while !reader.is_empty() {
        let key = reader.bytes().unwrap();
        if key.is_empty() {
            maps.push(std::mem::take(&mut map));
        } else {
            map.push((key, reader.bytes().unwrap()));
        }
    }
    assert!(map.is_empty());
    maps
}

/// A PSBT of maps.
pub fn join(maps: &[Vec<Record>]) -> Vec<u8> {
    let mut out = b"psbt\xff".to_vec();
    for map in maps {
        for (key, value) in map {
            write_bytes(&mut out, key);
            write_bytes(&mut out, value);
        }
        out.push(0);
    }
    out
}

/// The number of inputs, which the global map has.
pub fn input_count(global: &[Record]) -> usize {
    let value = |kind| global.iter().find(|(key, _)| key == &[kind]);
    match value(0) {
        Some((_, tx)) => Transaction::unserialize(&mut Reader::new(tx), false)
            .unwrap()
            .inputs
            .len(),
        None => {
            let count = Reader::new(&value(4).unwrap().1).compact_size().unwrap();
            usize::try_from(count).unwrap()
        }
    }
}

/// What Core writes after it read `raw`.
pub fn canonical(raw: &[u8]) -> Vec<u8> {
    let mut maps = maps(raw);
    let inputs = input_count(&maps[0]);
    for (index, map) in maps.iter_mut().enumerate() {
        let kind = match index {
            0 => Kind::Global,
            _ if index <= inputs => Kind::Input,
            _ => Kind::Output,
        };
        canonical_map(map, kind);
    }
    join(&maps)
}

fn canonical_map(map: &mut Vec<Record>, kind: Kind) {
    let is_final = kind == Kind::Input
        && map.iter().any(|(key, value)| match key.as_slice() {
            [7] => !value.is_empty(),
            [8] => value != &[0],
            _ => false,
        });
    map.retain(|(key, value)| !is_dropped(kind, is_final, key, value));
    for (key, value) in map.iter_mut() {
        match (kind, key[0]) {
            (Kind::Input, 0) => {
                *value = Transaction::unserialize(&mut Reader::new(value), true)
                    .unwrap()
                    .to_bytes_without_witness();
            }
            (Kind::Input, 0x16) | (Kind::Output, 7) => sort_leaf_hashes(value),
            // The zero leaf hash.
            (Kind::Input, 0x1b | 0x1c) if key.len() == 99 && key[67..] == [0; 32] => {
                key.truncate(67);
            }
            _ => {}
        }
    }
    map.sort_by_cached_key(|(key, value)| (rank(kind, key), order(kind, key, value)));
}

/// Null values, the version 0, and what is not written once there is a final script.
fn is_dropped(kind: Kind, is_final: bool, key: &[u8], value: &[u8]) -> bool {
    match (kind, key[0]) {
        (Kind::Global, 0xfb) => value == [0; 4],
        (Kind::Input, 1) => value.starts_with(&[0xff; 8]),
        (Kind::Input, 4 | 5 | 7) | (Kind::Output, 0 | 1) => {
            value.is_empty() || (is_final && key[0] != 7)
        }
        (Kind::Input, 8) => value == [0],
        (Kind::Input, 0x17 | 0x18) | (Kind::Output, 5) => value == [0; 32] || is_final,
        (Kind::Input, number) => is_final && PARTIAL.contains(&number),
        _ => false,
    }
}

fn rank(kind: Kind, key: &[u8]) -> usize {
    let types = match kind {
        Kind::Global => &GLOBAL[..],
        Kind::Input => &INPUT,
        Kind::Output => &OUTPUT,
    };
    types
        .iter()
        .position(|number| *number == key[0])
        .unwrap_or(usize::MAX)
}

/// The order within a type. Most are in the order of their keys.
fn order(kind: Kind, key: &[u8], value: &[u8]) -> Vec<Vec<u8>> {
    let data = key[1..].to_vec();
    match (kind, key[0]) {
        // By origin: the fingerprint, the number of steps, the steps as numbers; then by key and chain code.
        (Kind::Global, 1) => {
            let (fingerprint, path) = value.split_at(4);
            let path = path
                .chunks(4)
                .flat_map(|step| step.iter().rev().copied())
                .collect::<Vec<u8>>();
            vec![
                fingerprint.to_vec(),
                path.len().to_be_bytes().to_vec(),
                path,
                key[1 + 45..].to_vec(),
                key[1 + 13..1 + 45].to_vec(),
            ]
        }
        (Kind::Input, 2) => vec![hash160(&data).to_vec()],
        // By script and version, then the shorter control block.
        (Kind::Input, 0x15) => {
            let (version, script) = value.split_last().unwrap();
            vec![
                script.to_vec(),
                vec![*version],
                data.len().to_be_bytes().to_vec(),
                data,
            ]
        }
        // By aggregate key and leaf, then by participant. No leaf is the zero leaf.
        (Kind::Input, 0x1b | 0x1c) => {
            let (participant, rest) = data.split_at(33);
            vec![rest.to_vec(), participant.to_vec()]
        }
        _ => vec![key.to_vec()],
    }
}

/// A set of hashes in front of an origin.
fn sort_leaf_hashes(value: &mut Vec<u8>) {
    let mut reader = Reader::new(value);
    let mut hashes = reader.vector(Reader::array::<32>).unwrap();
    let origin = reader.take(reader.remaining()).unwrap().to_vec();
    hashes.sort_unstable();
    hashes.dedup();
    let mut out = Vec::new();
    rbw_keys::serialize::write_length(&mut out, hashes.len());
    for hash in hashes {
        out.extend_from_slice(&hash);
    }
    out.extend_from_slice(&origin);
    *value = out;
}
