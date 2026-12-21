//! Transactions: both serializations, both decoders on each other's bytes, txid, wtxid and size.

use bitcoin::consensus::encode::{deserialize, serialize};
use bitcoin::hashes::Hash as _;
use rbw_keys::Transaction;
use rbw_keys::serialize::Reader;

use crate::draw::{Ctx, our_tx, rb_tx};
use crate::known::TX_ZERO_INPUTS;
use crate::report::{Area, h};

/// Core's reading of bytes with witnesses allowed, to the end (`core:src/primitives/transaction.h:201-239`).
fn ours_decode(bytes: &[u8]) -> Option<Transaction> {
    let mut reader = Reader::new(bytes);
    let tx = Transaction::unserialize(&mut reader, true).ok()?;
    reader.is_empty().then_some(tx)
}

/// The edge cases the first cases are, before the random ones.
fn edge(ctx: &Ctx, case: u64) -> Option<Transaction> {
    let mut rng = ctx.rng("tx-edge", case);
    let mut tx = rng.transaction((1, 3), (0, 3), false);
    match case {
        // One input, no outputs, no witness.
        0 => tx.outputs.clear(),
        // A witness of one empty element: the form with witnesses.
        1 => tx.inputs[0].witness = vec![Vec::new()],
        // Witnesses on some inputs only.
        2 => {
            tx.inputs.push(tx.inputs[0].clone());
            tx.inputs[1].witness = vec![vec![1, 2, 3]];
        }
        // The CompactSize boundaries of the counts and of a script's length.
        3 => tx.inputs = vec![tx.inputs[0].clone(); 253],
        4 => tx.outputs = vec![rng.tx_out(); 0xfd],
        5 => tx.inputs[0].script_sig = vec![0x6a; 0xfd].into(),
        6 => tx.inputs[0].script_sig = vec![0x6a; 0xffff].into(),
        7 => tx.inputs[0].script_sig = vec![0x6a; 0x1_0000].into(),
        8 => tx.inputs[0].witness = vec![vec![7; 0x1_0000]; 3],
        // A version and lock time with the top bit set: Core's are unsigned, rust-bitcoin's version is signed.
        9 => {
            tx.version = 0xffff_ffff;
            tx.lock_time = 0xffff_ffff;
        }
        _ => return None,
    }
    Some(tx)
}

pub fn case(area: &mut Area, ctx: &Ctx, case: u64) {
    let tx = match edge(ctx, case) {
        Some(tx) => tx,
        None => {
            let mut rng = ctx.rng("tx", case);
            let witness = rng.chance(2, 3);
            // A few cases have no inputs: the KNOWN difference is confirmed on them.
            let inputs = if rng.chance(1, 40) { (0, 0) } else { (1, 6) };
            rng.transaction(inputs, (0, 6), witness)
        }
    };
    let rb = rb_tx(&tx);
    let ours_bytes = tx.to_bytes();
    let rb_bytes = serialize(&rb);

    // The identifiers do not depend on the form: the txid is always without witnesses.
    area.eq("txid", h(tx.txid().0), h(rb.compute_txid().to_byte_array()));
    // Written part by part, so that a transaction without inputs is in the plain form here too.
    area.eq(
        "without witnesses",
        h(tx.to_bytes_without_witness()),
        h(rb_legacy(&rb)),
    );

    if tx.inputs.is_empty() {
        // Core writes the plain form; rust-bitcoin writes the marker and flag, so the bytes and the wtxid differ.
        area.skip(TX_ZERO_INPUTS);
        area.confirm(TX_ZERO_INPUTS, ours_bytes != rb_bytes);
        area.confirm(
            TX_ZERO_INPUTS,
            tx.wtxid().0 != rb.compute_wtxid().to_byte_array(),
        );
        return;
    }

    // The negative control changes our side of this comparison only.
    let mut compared = ours_bytes.clone();
    if ctx.spoil("tx", case) {
        compared[0] ^= 1;
    }
    area.eq("bytes", h(&compared), h(&rb_bytes));
    area.eq(
        "wtxid",
        h(tx.wtxid().0),
        h(rb.compute_wtxid().to_byte_array()),
    );
    area.eq("total size", tx.total_size(), rb.total_size());
    area.eq(
        "base size",
        tx.to_bytes_without_witness().len(),
        rb.base_size(),
    );
    area.eq(
        "has witness",
        tx.has_witness(),
        rb.input.iter().any(|input| !input.witness.is_empty()),
    );
    // Each decoder on the other's bytes.
    let rb_read: Result<bitcoin::Transaction, _> = deserialize(&ours_bytes);
    area.check(rb_read.as_ref().is_ok_and(|read| *read == rb), || {
        format!(
            "rust-bitcoin reads our bytes as {:?}",
            rb_read.as_ref().map(|read| h(serialize(read)))
        )
    });
    let ours_read = ours_decode(&rb_bytes);
    area.check(ours_read.as_ref() == Some(&tx), || {
        format!(
            "we read rust-bitcoin's bytes as {:?}",
            ours_read.as_ref().map(|read| h(read.to_bytes()))
        )
    });
}

/// The bytes of a transaction without witnesses, as rust-bitcoin writes each part. Its `TxIn` is written without the
/// witness.
fn rb_legacy(tx: &bitcoin::Transaction) -> Vec<u8> {
    let mut out = serialize(&tx.version);
    out.extend(serialize(&tx.input));
    out.extend(serialize(&tx.output));
    out.extend(serialize(&tx.lock_time));
    out
}

/// Mutated bytes: both decoders must accept the same, and read them as the same transaction.
pub fn decode_case(area: &mut Area, ctx: &Ctx, case: u64) {
    let mut rng = ctx.rng("tx-decode", case);
    let witness = rng.chance(1, 2);
    let tx = rng.transaction((1, 4), (0, 4), witness);
    let mut bytes = tx.to_bytes();
    let mutations = rng.range(1, 3);
    for _ in 0..mutations {
        match rng.below(8) {
            0 if !bytes.is_empty() => {
                let at = rng.below(bytes.len());
                bytes[at] ^= 1 << rng.below(8);
            }
            1 if !bytes.is_empty() => {
                let at = rng.below(bytes.len());
                bytes[at] = rng.u8();
            }
            2 => {
                let keep = rng.below(bytes.len() + 1);
                bytes.truncate(keep);
            }
            3 => {
                let len = rng.range(1, 4);
                let extra = rng.bytes(len);
                bytes.extend(extra);
            }
            4 => {
                let at = rng.below(bytes.len() + 1);
                let byte = rng.u8();
                bytes.insert(at, byte);
            }
            5 if bytes.len() > 6 => {
                // The bytes after the version: no inputs, then a flag.
                bytes[4] = 0;
                bytes[5] = rng.pick(&[0, 1, 2, 3, 0x80]);
            }
            6 if !bytes.is_empty() => {
                let at = rng.below(bytes.len());
                bytes.remove(at);
            }
            _ => {
                // A CompactSize written in more bytes than it needs, which both must refuse.
                if bytes.len() > 5 && bytes[4] < 0xfd {
                    let count = bytes[4];
                    bytes.splice(4..5, [0xfd, count, 0]);
                }
            }
        }
    }
    let ours = ours_decode(&bytes);
    let theirs: Option<bitcoin::Transaction> = deserialize(&bytes).ok();
    // Core reads a flag of 0 after no inputs as a transaction without inputs or outputs; rust-bitcoin refuses it.
    let zero_inputs = ours.as_ref().is_some_and(|tx| tx.inputs.is_empty())
        || theirs.as_ref().is_some_and(|tx| tx.input.is_empty());
    if zero_inputs {
        area.skip(TX_ZERO_INPUTS);
        return;
    }
    area.check(ours == theirs.as_ref().map(our_tx), || {
        format!(
            "{:?}: ours {:?}, rust-bitcoin {:?}",
            h(&bytes),
            ours.as_ref().map(|tx| h(tx.to_bytes())),
            theirs.as_ref().map(|tx| h(serialize(tx)))
        )
    });
}
