//! PSBT version 0, where rust-bitcoin can hold what Core holds (spec/03a section 7.8). The generator writes records as
//! Core writes them, in any order. Both sides read the bytes and write them again, and what they write is compared
//! record by record; each side then reads the other's bytes and must write what it wrote before. Changed PSBTs are
//! compared for whether both refuse them.

use bitcoin::Psbt;
use bitcoin::hashes::{Hash as _, hash160, ripemd160, sha256, sha256d};
use rbw_keys::{Script, Transaction};
use rbw_psbt::decode_raw_psbt;

use crate::draw::{Ctx, Rng};
use crate::known::{
    PSBT_PREIMAGE_CHECKED, PSBT_RECORD_ORDER, PSBT_TAP_TREE_ORDER, PSBT_TRAILING_DATA,
    PSBT_UTXO_MISMATCH,
};
use crate::report::{Area, h};
use crate::taproot::{leaf_version, shape, x_only};

type Record = (Vec<u8>, Vec<u8>);

fn compact(n: usize) -> Vec<u8> {
    match n {
        0..=0xfc => vec![n as u8],
        0xfd..=0xffff => {
            let mut out = vec![0xfd];
            out.extend_from_slice(&(n as u16).to_le_bytes());
            out
        }
        _ => {
            let mut out = vec![0xfe];
            out.extend_from_slice(&(n as u32).to_le_bytes());
            out
        }
    }
}

fn with_length(bytes: &[u8]) -> Vec<u8> {
    let mut out = compact(bytes.len());
    out.extend_from_slice(bytes);
    out
}

fn key(kind: u8, data: &[u8]) -> Vec<u8> {
    let mut out = vec![kind];
    out.extend_from_slice(data);
    out
}

/// A PSBT before it is written: the unsigned transaction, the other global records, and the records of each input and
/// output.
struct Draft {
    tx: Transaction,
    global: Vec<Record>,
    inputs: Vec<Vec<Record>>,
    outputs: Vec<Vec<Record>>,
}

impl Draft {
    fn unsigned_tx(&self) -> Record {
        (vec![0x00], self.tx.to_bytes_without_witness())
    }

    /// The bytes, each map's records in a random order. Without the unsigned transaction if not `with_tx`, and
    /// without the last map if `drop_last`.
    fn bytes(&self, rng: &mut Rng, with_tx: bool, drop_last: bool) -> Vec<u8> {
        let mut out = b"psbt\xff".to_vec();
        let mut global = self.global.clone();
        if with_tx {
            global.push(self.unsigned_tx());
        }
        let count = 1 + self.inputs.len() + self.outputs.len() - usize::from(drop_last);
        for map in std::iter::once(&global)
            .chain(&self.inputs)
            .chain(&self.outputs)
            .take(count)
        {
            let mut map = map.clone();
            for i in (1..map.len()).rev() {
                map.swap(i, rng.below(i + 1));
            }
            for (key, value) in map {
                out.extend(with_length(&key));
                out.extend(with_length(&value));
            }
            out.push(0x00);
        }
        out
    }

    /// The maps as Core writes them, each sorted.
    fn maps(&self) -> Vec<Vec<Record>> {
        let mut global = self.global.clone();
        global.push(self.unsigned_tx());
        std::iter::once(&global)
            .chain(&self.inputs)
            .chain(&self.outputs)
            .map(|map| {
                let mut map = map.clone();
                map.sort();
                map
            })
            .collect()
    }
}

/// The maps of a PSBT's bytes, each sorted. `None` for bytes that do not split into records.
fn maps(bytes: &[u8]) -> Option<Vec<Vec<Record>>> {
    fn compact_at(bytes: &[u8], at: &mut usize) -> Option<usize> {
        let first = *bytes.get(*at)?;
        *at += 1;
        let width = match first {
            0xfd => 2,
            0xfe => 4,
            0xff => 8,
            n => return Some(usize::from(n)),
        };
        let mut n = 0u64;
        for i in 0..width {
            n |= u64::from(*bytes.get(*at + i)?) << (8 * i);
        }
        *at += width;
        usize::try_from(n).ok()
    }
    fn take(bytes: &[u8], at: &mut usize) -> Option<Vec<u8>> {
        let len = compact_at(bytes, at)?;
        let out = bytes.get(*at..at.checked_add(len)?)?.to_vec();
        *at += len;
        Some(out)
    }
    let mut at = 5;
    let mut out = Vec::new();
    let mut map = Vec::new();
    while at < bytes.len() {
        let key = take(bytes, &mut at)?;
        if key.is_empty() {
            map.sort();
            out.push(std::mem::take(&mut map));
            continue;
        }
        let value = take(bytes, &mut at)?;
        map.push((key, value));
    }
    map.is_empty().then_some(out)
}

/// The maps with the leaves of each output's taproot tree in the order of their bytes. Maps from `outputs_from` on are
/// outputs. A tree that does not split into leaves is left as it is.
fn trees_sorted(found: &[Vec<Record>], outputs_from: usize) -> Vec<Vec<Record>> {
    fn leaves(tree: &[u8]) -> Option<Vec<Vec<u8>>> {
        let mut out = Vec::new();
        let mut at = 0;
        while at < tree.len() {
            let start = at;
            at += 2;
            let len = usize::from(*tree.get(at)?);
            // Scripts in the generated trees are shorter than 0xfd bytes.
            if len >= 0xfd {
                return None;
            }
            at += 1 + len;
            out.push(tree.get(start..at)?.to_vec());
        }
        Some(out)
    }
    let mut out = found.to_vec();
    for map in out.iter_mut().skip(outputs_from) {
        for (key, value) in map.iter_mut() {
            if key.as_slice() == [0x06]
                && let Some(mut leaves) = leaves(value)
            {
                leaves.sort();
                *value = leaves.concat();
            }
        }
    }
    out
}

/// A fingerprint and a path, as Core writes a key origin.
fn origin(rng: &mut Rng) -> Vec<u8> {
    let mut out = rng.bytes(4);
    for _ in 0..rng.range(0, 5) {
        let step = rng.edgy_u32();
        out.extend_from_slice(&step.to_le_bytes());
    }
    out
}

/// A record of a type Core and rust-bitcoin do not know, or a proprietary one.
fn other_record(rng: &mut Rng, unknown_types: &[(u8, u8)]) -> Record {
    if rng.chance(1, 3) {
        let mut key = vec![0xfc];
        let id_len = rng.range(0, 6);
        key.extend(with_length(&rng.bytes(id_len)));
        key.extend(compact(rng.range(0, 0xfc)));
        let data_len = rng.range(0, 6);
        key.extend(rng.bytes(data_len));
        let value_len = rng.range(0, 20);
        (key, rng.bytes(value_len))
    } else {
        let (lo, hi) = rng.pick(unknown_types);
        let kind = rng.range(usize::from(lo), usize::from(hi)) as u8;
        let data_len = rng.range(0, 8);
        let key = key(kind, &rng.bytes(data_len));
        let value_len = rng.range(0, 20);
        (key, rng.bytes(value_len))
    }
}

/// A BIP340 signature as a PSBT holds it: 64 bytes, or 65 with a hash type that is not the default.
fn tap_signature(rng: &mut Rng) -> Vec<u8> {
    let mut out = rng.bytes(64);
    if rng.chance(1, 3) {
        out.push(rng.pick(&[0x01, 0x02, 0x03, 0x81, 0x82, 0x83]));
    }
    out
}

/// The value of a taproot key origin: the leaf hashes, sorted and once each, and the origin.
fn tap_origin(rng: &mut Rng) -> Vec<u8> {
    let mut hashes: Vec<[u8; 32]> = (0..rng.range(0, 3)).map(|_| rng.array()).collect();
    hashes.sort();
    hashes.dedup();
    let mut out = compact(hashes.len());
    for hash in hashes {
        out.extend_from_slice(&hash);
    }
    out.extend(origin(rng));
    out
}

/// Adds a record unless its key is there already.
fn add(record: Record, out: &mut Vec<Record>) {
    if !out.iter().any(|(key, _)| *key == record.0) {
        out.push(record);
    }
}

fn script(rng: &mut Rng) -> Vec<u8> {
    let len = rng.range(1, 60);
    rng.bytes(len)
}

/// The records of an input: its UTXOs, then either its final scripts or the partial data Core writes before them.
fn input(rng: &mut Rng, prev: Option<&Transaction>) -> Vec<Record> {
    let mut out: Vec<Record> = Vec::new();
    if let Some(prev) = prev {
        add((vec![0x00], prev.to_bytes_without_witness()), &mut out);
    }
    if rng.chance(1, 2) {
        let mut value = if rng.chance(1, 10) {
            rng.pick(&[0u64, 1, 2_100_000_000_000_000, i64::MAX as u64])
        } else {
            rng.next_u64() % 2_100_000_000_000_000
        }
        .to_le_bytes()
        .to_vec();
        let len = rng.range(0, 40);
        value.extend(with_length(&rng.bytes(len)));
        add((vec![0x01], value), &mut out);
    }
    if rng.chance(1, 5) {
        if rng.chance(1, 2) {
            add((vec![0x07], script(rng)), &mut out);
        }
        if out.iter().all(|(key, _)| *key != [0x07]) || rng.chance(1, 2) {
            let items = rng.range(1, 4);
            let mut value = compact(items);
            for _ in 0..items {
                let len = rng.range(0, 72);
                value.extend(with_length(&rng.bytes(len)));
            }
            add((vec![0x08], value), &mut out);
        }
    } else {
        for _ in 0..rng.range(0, 2) {
            let compressed = rng.chance(3, 4);
            let signer = rng.key(compressed);
            let hash = rng.array::<32>();
            let mut signature = signer.sign(&hash).expect("a signature");
            signature.push(rng.pick(&[0x01, 0x02, 0x03, 0x81, 0x82, 0x83]));
            add(
                (key(0x02, signer.pub_key().as_bytes()), signature),
                &mut out,
            );
        }
        if rng.chance(1, 3) {
            add((vec![0x03], rng.u32().to_le_bytes().to_vec()), &mut out);
        }
        if rng.chance(1, 3) {
            add((vec![0x04], script(rng)), &mut out);
        }
        if rng.chance(1, 3) {
            add((vec![0x05], script(rng)), &mut out);
        }
        for _ in 0..rng.range(0, 2) {
            let pub_key = rng.key(true).pub_key();
            add((key(0x06, pub_key.as_bytes()), origin(rng)), &mut out);
        }
        if rng.chance(1, 4) {
            let len = rng.range(0, 40);
            let preimage = rng.bytes(len);
            let (kind, hash) = match rng.below(4) {
                0 => (
                    0x0a,
                    ripemd160::Hash::hash(&preimage).to_byte_array().to_vec(),
                ),
                1 => (0x0b, sha256::Hash::hash(&preimage).to_byte_array().to_vec()),
                2 => (
                    0x0c,
                    hash160::Hash::hash(&preimage).to_byte_array().to_vec(),
                ),
                _ => (
                    0x0d,
                    sha256d::Hash::hash(&preimage).to_byte_array().to_vec(),
                ),
            };
            add((key(kind, &hash), preimage), &mut out);
        }
        if rng.chance(1, 4) {
            add((vec![0x13], tap_signature(rng)), &mut out);
        }
        if rng.chance(1, 4) {
            let mut data = x_only(rng).to_vec();
            data.extend(rng.array::<32>());
            add((key(0x14, &data), tap_signature(rng)), &mut out);
        }
        for _ in 0..rng.range(0, 2) {
            let version = leaf_version(rng);
            let mut control = vec![version | (rng.u8() & 1)];
            control.extend(x_only(rng));
            for _ in 0..rng.range(0, 3) {
                control.extend(rng.array::<32>());
            }
            let mut value = script(rng);
            value.push(version);
            add((key(0x15, &control), value), &mut out);
        }
        if rng.chance(1, 4) {
            add((key(0x16, &x_only(rng)), tap_origin(rng)), &mut out);
        }
        if rng.chance(1, 4) {
            add((vec![0x17], x_only(rng).to_vec()), &mut out);
        }
        if rng.chance(1, 4) {
            let mut root = rng.array::<32>();
            root[0] |= 1;
            add((vec![0x18], root.to_vec()), &mut out);
        }
    }
    for _ in 0..rng.range(0, 2) {
        let record = other_record(rng, &[(0x09, 0x09), (0x19, 0x19), (0x1d, 0xfb)]);
        add(record, &mut out);
    }
    out
}

fn output(rng: &mut Rng) -> Vec<Record> {
    let mut out: Vec<Record> = Vec::new();
    if rng.chance(1, 3) {
        add((vec![0x00], script(rng)), &mut out);
    }
    if rng.chance(1, 3) {
        add((vec![0x01], script(rng)), &mut out);
    }
    for _ in 0..rng.range(0, 2) {
        let pub_key = rng.key(true).pub_key();
        add((key(0x02, pub_key.as_bytes()), origin(rng)), &mut out);
    }
    if rng.chance(1, 3) {
        add((vec![0x05], x_only(rng).to_vec()), &mut out);
    }
    if rng.chance(1, 3) {
        let mut depths = Vec::new();
        let leaves = rng.range(1, 6);
        shape(rng, leaves, 0, &mut depths);
        let mut tree = Vec::new();
        for depth in depths {
            tree.push(depth as u8);
            tree.push(leaf_version(rng));
            tree.extend(with_length(&script(rng)));
        }
        add((vec![0x06], tree), &mut out);
    }
    if rng.chance(1, 3) {
        add((key(0x07, &x_only(rng)), tap_origin(rng)), &mut out);
    }
    for _ in 0..rng.range(0, 2) {
        let record = other_record(rng, &[(0x09, 0xfb)]);
        add(record, &mut out);
    }
    out
}

fn draft(rng: &mut Rng) -> Draft {
    let mut tx = rng.transaction((1, 3), (0, 3), false);
    let mut inputs = Vec::with_capacity(tx.inputs.len());
    for input_index in 0..tx.inputs.len() {
        tx.inputs[input_index].script_sig = Script::new();
        let prev = rng.chance(1, 3).then(|| {
            let prev = rng.transaction((1, 2), (1, 3), false);
            tx.inputs[input_index].prevout.txid = prev.txid();
            tx.inputs[input_index].prevout.index = rng.below(prev.outputs.len()) as u32;
            prev
        });
        inputs.push(input(rng, prev.as_ref()));
    }
    let outputs = (0..tx.outputs.len()).map(|_| output(rng)).collect();

    let mut global: Vec<Record> = Vec::new();
    for _ in 0..rng.range(0, 2) {
        let mut data = rng
            .pick(&[[0x04, 0x88, 0xb2, 0x1e], [0x04, 0x35, 0x87, 0xcf]])
            .to_vec();
        let depth = rng.pick(&[0, 1, 2, 255]);
        data.push(depth);
        if depth == 0 {
            data.extend([0; 8]);
        } else {
            data.extend(rng.bytes(8));
        }
        data.extend(rng.bytes(32));
        data.extend_from_slice(rng.key(true).pub_key().as_bytes());
        global.push((key(0x01, &data), origin(rng)));
    }
    for _ in 0..rng.range(0, 2) {
        let record = other_record(rng, &[(0x07, 0xfa)]);
        if !global.iter().any(|(key, _)| *key == record.0) {
            global.push(record);
        }
    }
    Draft {
        tx,
        global,
        inputs,
        outputs,
    }
}

/// Where two lists of maps first differ, by map and record type.
fn first_difference(ours: &[Vec<Record>], theirs: &[Vec<Record>]) -> String {
    if ours.len() != theirs.len() {
        return format!("{} maps and {} maps", ours.len(), theirs.len());
    }
    for (index, (a, b)) in ours.iter().zip(theirs).enumerate() {
        if a != b {
            let only_ours: Vec<String> = a
                .iter()
                .filter(|record| !b.contains(record))
                .map(|(key, value)| format!("{:?}={:?}", h(key), h(value)))
                .collect();
            let only_theirs: Vec<String> = b
                .iter()
                .filter(|record| !a.contains(record))
                .map(|(key, value)| format!("{:?}={:?}", h(key), h(value)))
                .collect();
            return format!(
                "map {index}: only ours [{}], only rust-bitcoin [{}]",
                only_ours.join(" "),
                only_theirs.join(" ")
            );
        }
    }
    "no difference".to_owned()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Change {
    None,
    DuplicateRecord,
    NoUnsignedTx,
    MissingMap,
    TrailingData,
    UtxoMismatch,
    WrongPreimage,
    WrongSize,
    KeyData,
    ScriptSig,
}

pub fn case(area: &mut Area, ctx: &Ctx, case: u64) {
    let mut rng = ctx.rng("psbt", case);
    let mut draft = draft(&mut rng);
    let change = if rng.chance(3, 4) {
        Change::None
    } else {
        rng.pick(&[
            Change::DuplicateRecord,
            Change::NoUnsignedTx,
            Change::MissingMap,
            Change::TrailingData,
            Change::UtxoMismatch,
            Change::WrongPreimage,
            Change::WrongSize,
            Change::KeyData,
            Change::ScriptSig,
        ])
    };
    let expected = draft.maps();
    let mut with_tx = true;
    let mut drop_map = false;
    let mut trailing = false;
    let applied = match change {
        Change::None => true,
        Change::DuplicateRecord => {
            let map = rng.below(draft.inputs.len() + draft.outputs.len() + 1);
            let records = match map {
                0 => &mut draft.global,
                n if n <= draft.inputs.len() => &mut draft.inputs[n - 1],
                n => &mut draft.outputs[n - 1 - draft.inputs.len()],
            };
            if records.is_empty() {
                // The unsigned transaction twice.
                let tx = draft.unsigned_tx();
                draft.global.push(tx);
            } else {
                let record = records[rng.below(records.len())].clone();
                records.push(record);
            }
            true
        }
        Change::NoUnsignedTx => {
            with_tx = false;
            true
        }
        Change::MissingMap => {
            drop_map = true;
            true
        }
        Change::TrailingData => {
            trailing = true;
            true
        }
        Change::UtxoMismatch => {
            let index = draft
                .inputs
                .iter()
                .position(|records| records.iter().any(|(key, _)| *key == [0x00]));
            index.is_some_and(|index| {
                let prevout = &mut draft.tx.inputs[index].prevout;
                if rng.chance(1, 2) {
                    prevout.txid.0[rng.below(32)] ^= 1;
                } else {
                    // Past the outputs of any transaction here, which has at most 256.
                    prevout.index = u32::MAX - rng.below(3) as u32;
                }
                true
            })
        }
        Change::WrongPreimage => draft.inputs.iter_mut().any(|records| {
            records
                .iter_mut()
                .find(|(key, _)| matches!(key.first(), Some(0x0a..=0x0d)))
                .map(|(_, value)| value.push(0))
                .is_some()
        }),
        Change::WrongSize => draft.inputs.iter_mut().any(|records| {
            records
                .iter_mut()
                .find(|(key, _)| matches!(key.as_slice(), [0x03] | [0x17] | [0x18]))
                .map(|(_, value)| {
                    value.pop();
                })
                .is_some()
        }),
        Change::KeyData => draft.inputs.iter_mut().any(|records| {
            records
                .iter_mut()
                .find(|(key, _)| matches!(key.as_slice(), [0x01] | [0x03] | [0x04] | [0x07]))
                .map(|(key, _)| key.push(0))
                .is_some()
        }),
        Change::ScriptSig => {
            draft.tx.inputs[0].script_sig = Script::from(vec![0x51]);
            true
        }
    };
    if !applied {
        return;
    }
    let mut bytes = draft.bytes(&mut rng, with_tx, drop_map);
    if trailing {
        bytes.push(rng.u8());
    }

    let ours = decode_raw_psbt(&bytes);
    let theirs = Psbt::deserialize(&bytes);
    match change {
        Change::TrailingData => {
            area.skip(PSBT_TRAILING_DATA);
            area.confirm(PSBT_TRAILING_DATA, ours.is_err() && theirs.is_ok());
            return;
        }
        Change::UtxoMismatch => {
            area.skip(PSBT_UTXO_MISMATCH);
            area.confirm(PSBT_UTXO_MISMATCH, ours.is_err() && theirs.is_ok());
            return;
        }
        Change::WrongPreimage => {
            area.skip(PSBT_PREIMAGE_CHECKED);
            area.confirm(PSBT_PREIMAGE_CHECKED, ours.is_ok() && theirs.is_err());
            return;
        }
        _ => {}
    }
    area.check(ours.is_ok() == theirs.is_ok(), || {
        format!(
            "accepted: ours {:?}, rust-bitcoin {:?}",
            ours.as_ref().err(),
            theirs.as_ref().err().map(|error| error.to_string())
        )
    });
    if change != Change::None {
        return;
    }
    let (Ok(ours), Ok(theirs)) = (ours, theirs) else {
        return;
    };

    let Ok(a) = ours.to_bytes() else {
        area.check(false, || "ours did not write the PSBT".to_owned());
        return;
    };
    let b = theirs.serialize();
    let (ours_maps, theirs_maps) = (maps(&a), maps(&b));
    // rust-bitcoin writes a taproot tree's leaves in its builder's order, Core as it read them: the trees are compared
    // with their leaves sorted, and the order is counted under its KNOWN entry.
    let outputs_from = 1 + draft.inputs.len();
    let sorted = |found: &Option<Vec<Vec<Record>>>| {
        found
            .as_deref()
            .map(|found| trees_sorted(found, outputs_from))
    };
    let (ours_sorted, theirs_sorted) = (sorted(&ours_maps), sorted(&theirs_maps));
    area.check(
        ours_sorted.is_some() && ours_sorted == theirs_sorted,
        || {
            format!(
                "records: {}",
                first_difference(
                    ours_sorted.as_deref().unwrap_or_default(),
                    theirs_sorted.as_deref().unwrap_or_default()
                )
            )
        },
    );
    let reordered = ours_maps != theirs_maps;
    if reordered {
        area.skip(PSBT_TAP_TREE_ORDER);
    }
    area.check(ours_maps.as_ref() == Some(&expected), || {
        format!(
            "records against Core's: {}",
            first_difference(ours_maps.as_deref().unwrap_or_default(), &expected)
        )
    });
    if a != b {
        area.skip(PSBT_RECORD_ORDER);
    }
    // Each reads what the other wrote, and writes what it wrote before: ours keeps the order of the tree it read.
    let again = decode_raw_psbt(&b)
        .ok()
        .and_then(|psbt| psbt.to_bytes().ok());
    let agrees = if reordered {
        again
            .as_deref()
            .and_then(maps)
            .map(|found| trees_sorted(&found, outputs_from))
            == ours_sorted
    } else {
        again.as_ref() == Some(&a)
    };
    area.check(agrees, || {
        "ours, reading rust-bitcoin's bytes, wrote other bytes".to_owned()
    });
    let again = Psbt::deserialize(&a).ok().map(|psbt| psbt.serialize());
    area.check(again.as_ref() == Some(&b), || {
        "rust-bitcoin, reading our bytes, wrote other bytes".to_owned()
    });
}
