//! Signature hashes: legacy (`SigVersion::BASE`), BIP143 and BIP341/342.

use bitcoin::hashes::{Hash as _, sha256d};
use bitcoin::script::Instruction;
use bitcoin::sighash::{Annex, EcdsaSighashType, Prevouts, SighashCache, TapSighashType};
use bitcoin::{Amount, ScriptBuf, TapLeafHash};
use rbw_keys::sighash::{
    PrecomputedTransactionData, Tapscript, annex_hash, legacy_signature_hash,
    schnorr_signature_hash, witness_v0_signature_hash,
};
use rbw_keys::{Script, Transaction, TxOut};

use crate::draw::{Ctx, Rng, rb_tx, rb_tx_out};
use crate::known::LEGACY_SCRIPT_CODE;
use crate::report::{Area, oh};

const STANDARD: [u32; 6] = [0x01, 0x02, 0x03, 0x81, 0x82, 0x83];

/// A hash type for the ECDSA hashes: one of the six, one that is not, or any 32 bits.
fn ecdsa_type(rng: &mut Rng) -> u32 {
    match rng.below(4) {
        0 | 1 => rng.pick(&STANDARD),
        2 => rng.pick(&[
            0x00,
            0x04,
            0x1f,
            0x20,
            0x41,
            0x43,
            0x80,
            0x84,
            0xa2,
            0xa3,
            0xff,
            0x0103,
            0x8000_0001,
            0x8000_0003,
            0xffff_ff83,
            0xffff_ffff,
        ]),
        _ => rng.u32(),
    }
}

/// A transaction and an input of it. Every seventh case has no output at the input's index, for `SIGHASH_SINGLE`.
fn tx_and_input(rng: &mut Rng, case: u64) -> (Transaction, usize) {
    let witness = rng.chance(1, 3);
    let mut tx = rng.transaction((1, 6), (0, 6), witness);
    let index = rng.below(tx.inputs.len());
    if case % 7 == 0 {
        tx.outputs.truncate(index);
    }
    (tx, index)
}

/// The script without its `OP_CODESEPARATOR`s, as rust-bitcoin reads its opcodes: those before an opcode it cannot
/// read, and the rest of the script as it is.
fn without_separators(script: &[u8]) -> Vec<u8> {
    let buf = ScriptBuf::from_bytes(script.to_vec());
    let mut out = Vec::with_capacity(script.len());
    let mut last = 0;
    for item in buf.instruction_indices() {
        match item {
            Ok((index, Instruction::Op(op))) if op.to_u8() == 0xab => {
                out.extend_from_slice(&script[last..index]);
                last = index + 1;
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    out.extend_from_slice(&script[last..]);
    out
}

/// Where Core's `GetScriptOp` leaves its iterator at an opcode it cannot read: past the opcode and the size bytes it
/// read (`core:src/script/script.cpp:313-358`). `None` for a script it reads to its end.
fn core_stop(script: &[u8]) -> Option<usize> {
    let mut pc = 0;
    while pc < script.len() {
        let opcode = script[pc];
        pc += 1;
        if opcode > 0x4e {
            continue;
        }
        let width = match opcode {
            0x4c => 1,
            0x4d => 2,
            0x4e => 4,
            _ => 0,
        };
        if script.len() - pc < width {
            return Some(pc);
        }
        let mut size = usize::from(opcode);
        if width > 0 {
            let mut bytes = [0; 4];
            bytes[..width].copy_from_slice(&script[pc..pc + width]);
            size = u32::from_le_bytes(bytes) as usize;
            pc += width;
        }
        if script.len() - pc < size {
            return Some(pc);
        }
        pc += size;
    }
    None
}

pub fn legacy_case(area: &mut Area, ctx: &Ctx, case: u64) {
    let mut rng = ctx.rng("legacy-sighash", case);
    let (tx, index) = tx_and_input(&mut rng, case);
    let mut hash_type = ecdsa_type(&mut rng);
    if case % 7 == 0 && rng.chance(1, 2) {
        hash_type = rng.pick(&[0x03, 0x83, 0x23, 0xffff_ffe3]);
    }
    let script = match rng.below(4) {
        0 => rng.raw_script(),
        1 => rng.script(8, true),
        _ => rng.script(8, false),
    };
    let ours = legacy_signature_hash(&Script::from(script.clone()), &tx, index, hash_type as i32);
    let rb = rb_tx(&tx);
    let cache = SighashCache::new(&rb);
    let theirs = cache
        .legacy_signature_hash(
            index,
            &ScriptBuf::from_bytes(without_separators(&script)),
            hash_type,
        )
        .ok()
        .map(|hash| hash.to_byte_array());
    match core_stop(&script) {
        Some(stop) if stop < script.len() => {
            // Core's script code ends where it stopped reading, and its length is still that of the whole script
            // (`core:src/script/interpreter.cpp:1282-1302`); rust-bitcoin writes the rest too. Where both answer the
            // hash of 1 of the SIGHASH_SINGLE bug, nothing was hashed.
            area.skip(LEGACY_SCRIPT_CODE);
            let mut one = [0; 32];
            one[0] = 1;
            if ours != Some(one) {
                area.confirm(LEGACY_SCRIPT_CODE, ours != theirs);
            }
        }
        // Read to the end, or stopped at the end: Core's script code is the script without its separators.
        _ => area.eq("legacy sighash", oh(ours), oh(theirs)),
    }
}

pub fn bip143_case(area: &mut Area, ctx: &Ctx, case: u64) {
    let mut rng = ctx.rng("bip143-sighash", case);
    let (tx, index) = tx_and_input(&mut rng, case);
    let hash_type = ecdsa_type(&mut rng);
    let separators = rng.chance(1, 4);
    let script = match rng.below(3) {
        0 => rng.raw_script(),
        _ => rng.script(6, separators),
    };
    let amount = rng.amount();
    let script_code = Script::from(script.clone());
    let ours = witness_v0_signature_hash(&script_code, &tx, index, hash_type as i32, amount, None);
    let precomputed = PrecomputedTransactionData::new(&tx, Vec::new(), true);
    let ours_cached = precomputed.as_ref().and_then(|cache| {
        witness_v0_signature_hash(
            &script_code,
            &tx,
            index,
            hash_type as i32,
            amount,
            Some(cache),
        )
    });

    let rb = rb_tx(&tx);
    let mut cache = SighashCache::new(&rb);
    let script = ScriptBuf::from_bytes(script);
    let value = Amount::from_sat(amount as u64);
    let theirs = match EcdsaSighashType::from_standard(hash_type) {
        Ok(kind) => cache
            .p2wsh_signature_hash(index, &script, value, kind)
            .ok()
            .map(|hash| hash.to_byte_array()),
        Err(_) => {
            // rust-bitcoin takes the six types only. Core hashes any 32 bits and treats them as the type of the same
            // kind (`core:src/script/interpreter.cpp:1275-1279`): that type's preimage, whose last four bytes are the
            // type, with the type itself there.
            let kind = EcdsaSighashType::from_consensus(hash_type);
            let mut preimage = Vec::new();
            cache
                .segwit_v0_encode_signing_data_to(&mut preimage, index, &script, value, kind)
                .ok()
                .map(|()| {
                    let at = preimage.len() - 4;
                    preimage[at..].copy_from_slice(&hash_type.to_le_bytes());
                    sha256d::Hash::hash(&preimage).to_byte_array()
                })
        }
    };
    area.eq("bip143 sighash", oh(ours), oh(theirs));
    area.eq("bip143 sighash, precomputed", oh(ours_cached), oh(theirs));
}

/// A hash type of BIP341: each of the 256 bytes once, then mostly the seven that are one.
fn taproot_type(rng: &mut Rng, case: u64) -> u8 {
    if case < 256 {
        case as u8
    } else if rng.chance(3, 4) {
        rng.pick(&[0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83])
    } else {
        rng.u8()
    }
}

pub fn taproot_case(area: &mut Area, ctx: &Ctx, case: u64) {
    let mut rng = ctx.rng("taproot-sighash", case);
    let (tx, index) = tx_and_input(&mut rng, case);
    let spent: Vec<TxOut> = tx.inputs.iter().map(|_| rng.tx_out()).collect();
    let hash_type = taproot_type(&mut rng, case);
    let annex = rng.chance(1, 3).then(|| {
        let mut annex = vec![0x50];
        let len = rng.length(40);
        annex.extend(rng.bytes(len));
        annex
    });
    let script_path = rng.chance(1, 2).then(|| {
        let position = if rng.chance(1, 2) {
            u32::MAX
        } else {
            rng.edgy_u32()
        };
        (rng.array::<32>(), position)
    });

    let Some(precomputed) = PrecomputedTransactionData::new(&tx, spent.clone(), true) else {
        area.check(false, || "no precomputed data".to_owned());
        return;
    };
    let annex_hash = annex.as_deref().map(annex_hash);
    let tapscript = script_path.map(|(leaf, position)| Tapscript {
        tapleaf_hash: leaf,
        code_separator_position: position,
    });
    let ours = schnorr_signature_hash(
        &tx,
        index,
        hash_type,
        &precomputed,
        annex_hash.as_ref(),
        tapscript.as_ref(),
    );

    let rb = rb_tx(&tx);
    let spent_rb: Vec<bitcoin::TxOut> = spent.iter().map(rb_tx_out).collect();
    let mut cache = SighashCache::new(&rb);
    let theirs = TapSighashType::from_consensus_u8(hash_type)
        .ok()
        .and_then(|kind| {
            let annex = match annex.as_deref() {
                Some(bytes) => Some(Annex::new(bytes).ok()?),
                None => None,
            };
            let leaf =
                script_path.map(|(leaf, position)| (TapLeafHash::from_byte_array(leaf), position));
            cache
                .taproot_signature_hash(
                    index,
                    &Prevouts::All(spent_rb.as_slice()),
                    annex,
                    leaf,
                    kind,
                )
                .ok()
        })
        .map(|hash| hash.to_byte_array());
    area.eq("taproot sighash", oh(ours), oh(theirs));
}
