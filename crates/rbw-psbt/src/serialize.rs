//! Writing a PSBT: `Serialize` of the three maps (`core:src/psbt.h:359-555`, `:983-1063`, `:1271-1346`).

use std::collections::BTreeMap;

use rbw_coreutil::encode_base64;
use rbw_keys::serialize::{Sink, write_bytes, write_length};
use rbw_keys::signature_data::{MuSig2Participants, TapKeyOrigins};
use rbw_keys::taproot_builder::LeafScript;
use rbw_keys::{KeyOriginInfo, PubKey, Script};

use crate::error::SerializeError;
use crate::fields::{ProprietaryRecords, PsbtVersion, UnknownRecords};
use crate::input::PsbtInput;
use crate::output::PsbtOutput;
use crate::psbt::PartiallySignedTransaction;
use crate::record::{MAGIC, SEPARATOR, global, input, output};

/// The key of a record: its type, and what else is in it.
fn write_key(sink: &mut impl Sink, kind: u8, data: &[&[u8]]) {
    let len = data.iter().map(|part| part.len()).sum::<usize>();
    write_length(sink, len.saturating_add(1));
    sink.put(&[kind]);
    for part in data {
        sink.put(part);
    }
}

/// A record whose key is its type.
fn write_record(sink: &mut impl Sink, kind: u8, value: &[u8]) {
    write_key(sink, kind, &[]);
    write_bytes(sink, value);
}

/// A record of a script, unless it is empty.
fn write_script(sink: &mut impl Sink, kind: u8, script: &Script) {
    if !script.is_empty() {
        write_record(sink, kind, script.as_bytes());
    }
}

/// A record of an optional number.
fn write_u32(sink: &mut impl Sink, kind: u8, number: Option<u32>) {
    if let Some(number) = number {
        write_record(sink, kind, &number.to_le_bytes());
    }
}

/// A record of a number as a `CompactSize`.
fn write_count(sink: &mut impl Sink, kind: u8, count: usize) {
    let mut value = Vec::new();
    write_length(&mut value, count);
    write_record(sink, kind, &value);
}

/// `SerializeKeyOrigin` (`core:src/psbt.h:186-194`).
fn write_key_origin(sink: &mut impl Sink, origin: &KeyOriginInfo) {
    sink.put(&origin.fingerprint);
    for child in &origin.path {
        sink.put(&child.to_le_bytes());
    }
}

/// The number of bytes [`write_key_origin`] writes.
fn key_origin_size(origin: &KeyOriginInfo) -> usize {
    origin.path.len().saturating_add(1).saturating_mul(4)
}

/// `SerializeHDKeypath` (`core:src/psbt.h:196-202`).
fn write_hd_keypath(sink: &mut impl Sink, origin: &KeyOriginInfo) {
    write_length(sink, key_origin_size(origin));
    write_key_origin(sink, origin);
}

/// `SerializeHDKeypaths` (`core:src/psbt.h:204-215`).
fn write_hd_keypaths(
    sink: &mut impl Sink,
    kind: u8,
    paths: &BTreeMap<PubKey, KeyOriginInfo>,
) -> Result<(), SerializeError> {
    for (key, origin) in paths {
        if !key.is_valid() {
            return Err(SerializeError::InvalidPubKey);
        }
        write_key(sink, kind, &[key.as_bytes()]);
        write_hd_keypath(sink, origin);
    }
    Ok(())
}

/// Taproot key paths (`core:src/psbt.h:447-456`, `:1034-1043`).
fn write_tap_bip32_paths(sink: &mut impl Sink, kind: u8, paths: &TapKeyOrigins) {
    for (key, (leaf_hashes, origin)) in paths {
        write_key(sink, kind, &[&key.0]);
        let mut value = Vec::new();
        write_length(&mut value, leaf_hashes.len());
        for hash in leaf_hashes {
            value.put(hash);
        }
        write_key_origin(&mut value, origin);
        write_bytes(sink, &value);
    }
}

/// MuSig2 participants (`core:src/psbt.h:470-479`, `:1045-1054`).
fn write_musig2_participants(sink: &mut impl Sink, kind: u8, participants: &MuSig2Participants) {
    for (aggregate, keys) in participants {
        write_key(sink, kind, &[aggregate.as_bytes()]);
        let value: Vec<u8> = keys
            .iter()
            .flat_map(|key| key.as_bytes().iter().copied())
            .collect();
        write_bytes(sink, &value);
    }
}

/// The key of a MuSig2 nonce or partial signature: no leaf hash if it is zero (`core:src/psbt.h:481-505`).
fn write_musig2_key(
    sink: &mut impl Sink,
    kind: u8,
    participant: &PubKey,
    (aggregate, leaf_hash): &(PubKey, [u8; 32]),
) {
    let leaf_hash = if leaf_hash == &[0; 32] {
        &[][..]
    } else {
        leaf_hash
    };
    write_key(
        sink,
        kind,
        &[participant.as_bytes(), aggregate.as_bytes(), leaf_hash],
    );
}

fn write_proprietary(sink: &mut impl Sink, records: &ProprietaryRecords) {
    for record in records {
        write_bytes(sink, &record.key);
        write_bytes(sink, &record.value);
    }
}

fn write_unknown(sink: &mut impl Sink, records: &UnknownRecords) {
    for (key, value) in records {
        write_bytes(sink, key);
        write_bytes(sink, value);
    }
}

/// A record of an object that writes itself.
fn write_object(sink: &mut impl Sink, kind: u8, write: impl FnOnce(&mut Vec<u8>)) {
    let mut value = Vec::new();
    write(&mut value);
    write_record(sink, kind, &value);
}

impl PsbtInput {
    /// `Serialize` (`core:src/psbt.h:359-555`). When a final script or witness is there, what it was made from is left out.
    pub fn serialize(&self, sink: &mut impl Sink) -> Result<(), SerializeError> {
        if let Some(transaction) = &self.non_witness_utxo {
            write_object(sink, input::NON_WITNESS_UTXO, |value| {
                transaction.serialize(value, false);
            });
        }
        if !self.witness_utxo.is_null() {
            write_object(sink, input::WITNESS_UTXO, |value| {
                self.witness_utxo.serialize(value);
            });
        }
        if !self.is_signed() {
            self.serialize_unsigned(sink)?;
        }

        write_script(sink, input::SCRIPT_SIG, &self.final_script_sig);
        if !self.final_script_witness.is_empty() {
            write_object(sink, input::SCRIPT_WITNESS, |value| {
                write_length(value, self.final_script_witness.len());
                for element in &self.final_script_witness {
                    write_bytes(value, element);
                }
            });
        }

        if self.version() >= PsbtVersion::V2 {
            write_record(sink, input::PREVIOUS_TXID, &self.prev_txid.0);
            write_record(sink, input::OUTPUT_INDEX, &self.prev_out.to_le_bytes());
            write_u32(sink, input::SEQUENCE, self.sequence);
            write_u32(sink, input::REQUIRED_TIME_LOCKTIME, self.time_locktime);
            write_u32(sink, input::REQUIRED_HEIGHT_LOCKTIME, self.height_locktime);
        }

        write_proprietary(sink, &self.proprietary);
        write_unknown(sink, &self.unknown);
        sink.put(&[SEPARATOR]);
        Ok(())
    }

    /// The fields of an input that has no final script and witness (`core:src/psbt.h:371-506`).
    fn serialize_unsigned(&self, sink: &mut impl Sink) -> Result<(), SerializeError> {
        for pair in self.partial_sigs.values() {
            write_key(sink, input::PARTIAL_SIG, &[pair.pub_key.as_bytes()]);
            write_bytes(sink, &pair.signature);
        }
        if let Some(sighash_type) = self.sighash_type {
            write_record(sink, input::SIGHASH, &sighash_type.to_le_bytes());
        }
        write_script(sink, input::REDEEM_SCRIPT, &self.redeem_script);
        write_script(sink, input::WITNESS_SCRIPT, &self.witness_script);
        write_hd_keypaths(sink, input::BIP32_DERIVATION, &self.hd_keypaths)?;

        for (hash, preimage) in &self.ripemd160_preimages {
            write_key(sink, input::RIPEMD160, &[hash]);
            write_bytes(sink, preimage);
        }
        for (hash, preimage) in &self.sha256_preimages {
            write_key(sink, input::SHA256, &[hash]);
            write_bytes(sink, preimage);
        }
        for (hash, preimage) in &self.hash160_preimages {
            write_key(sink, input::HASH160, &[hash]);
            write_bytes(sink, preimage);
        }
        for (hash, preimage) in &self.hash256_preimages {
            write_key(sink, input::HASH256, &[hash]);
            write_bytes(sink, preimage);
        }

        if !self.tap_key_sig.is_empty() {
            write_record(sink, input::TAP_KEY_SIG, &self.tap_key_sig);
        }
        for ((key, leaf_hash), signature) in &self.tap_script_sigs {
            write_key(sink, input::TAP_SCRIPT_SIG, &[&key.0, leaf_hash]);
            write_bytes(sink, signature);
        }
        for ((LeafScript(script), leaf_version), control_blocks) in &self.tap_scripts {
            for control_block in control_blocks {
                write_key(sink, input::TAP_LEAF_SCRIPT, &[&control_block.0]);
                write_length(sink, script.len().saturating_add(1));
                sink.put(script);
                sink.put(&[*leaf_version]);
            }
        }
        write_tap_bip32_paths(sink, input::TAP_BIP32_DERIVATION, &self.tap_bip32_paths);
        if !self.tap_internal_key.is_null() {
            write_record(sink, input::TAP_INTERNAL_KEY, &self.tap_internal_key.0);
        }
        if self.tap_merkle_root != [0; 32] {
            write_record(sink, input::TAP_MERKLE_ROOT, &self.tap_merkle_root);
        }

        write_musig2_participants(
            sink,
            input::MUSIG2_PARTICIPANT_PUBKEYS,
            &self.musig2_participants,
        );
        for (aggregate, pub_nonces) in &self.musig2_pub_nonces {
            for (participant, pub_nonce) in pub_nonces {
                write_musig2_key(sink, input::MUSIG2_PUB_NONCE, participant, aggregate);
                write_bytes(sink, pub_nonce);
            }
        }
        for (aggregate, partial_sigs) in &self.musig2_partial_sigs {
            for (participant, partial_sig) in partial_sigs {
                write_musig2_key(sink, input::MUSIG2_PARTIAL_SIG, participant, aggregate);
                write_bytes(sink, partial_sig);
            }
        }
        Ok(())
    }
}

impl PsbtOutput {
    /// `Serialize` (`core:src/psbt.h:983-1063`). Proprietary records come before the taproot fields.
    pub fn serialize(&self, sink: &mut impl Sink) -> Result<(), SerializeError> {
        write_script(sink, output::REDEEM_SCRIPT, &self.redeem_script);
        write_script(sink, output::WITNESS_SCRIPT, &self.witness_script);
        write_hd_keypaths(sink, output::BIP32_DERIVATION, &self.hd_keypaths)?;
        if self.version() >= PsbtVersion::V2 {
            write_record(sink, output::AMOUNT, &self.amount.to_le_bytes());
            // An empty script, too.
            write_record(sink, output::SCRIPT, self.script.as_bytes());
        }
        write_proprietary(sink, &self.proprietary);
        if !self.tap_internal_key.is_null() {
            write_record(sink, output::TAP_INTERNAL_KEY, &self.tap_internal_key.0);
        }
        if !self.tap_tree.is_empty() {
            write_object(sink, output::TAP_TREE, |value| {
                for (depth, leaf_version, LeafScript(script)) in self.tap_tree.leaves() {
                    value.put(&[*depth, *leaf_version]);
                    write_bytes(value, script);
                }
            });
        }
        write_tap_bip32_paths(sink, output::TAP_BIP32_DERIVATION, &self.tap_bip32_paths);
        write_musig2_participants(
            sink,
            output::MUSIG2_PARTICIPANT_PUBKEYS,
            &self.musig2_participants,
        );
        write_unknown(sink, &self.unknown);
        sink.put(&[SEPARATOR]);
        Ok(())
    }
}

impl PartiallySignedTransaction {
    /// `Serialize` (`core:src/psbt.h:1271-1346`).
    pub fn serialize(&self, sink: &mut impl Sink) -> Result<(), SerializeError> {
        sink.put(&MAGIC);
        if self.version < PsbtVersion::V2 {
            let transaction = self.unsigned_tx().ok_or(SerializeError::NoUnsignedTx)?;
            write_object(sink, global::UNSIGNED_TX, |value| {
                transaction.serialize(value, false);
            });
        }
        for (origin, xpubs) in &self.xpubs {
            for xpub in xpubs {
                let xpub = xpub.encode().ok_or(SerializeError::InvalidPubKey)?;
                write_key(sink, global::XPUB, &[&xpub]);
                write_hd_keypath(sink, origin);
            }
        }
        if self.version >= PsbtVersion::V2 {
            write_u32(sink, global::TX_VERSION, Some(self.tx_version));
            write_u32(sink, global::FALLBACK_LOCKTIME, self.fallback_locktime);
            write_count(sink, global::INPUT_COUNT, self.inputs.len());
            write_count(sink, global::OUTPUT_COUNT, self.outputs.len());
            if let Some(flags) = self.tx_modifiable {
                write_record(sink, global::TX_MODIFIABLE, &[flags.0]);
            }
            write_u32(sink, global::VERSION, Some(self.version.number()));
        }
        write_proprietary(sink, &self.proprietary);
        write_unknown(sink, &self.unknown);
        sink.put(&[SEPARATOR]);

        for input in &self.inputs {
            input.serialize(sink)?;
        }
        for output in &self.outputs {
            output.serialize(sink)?;
        }
        Ok(())
    }

    /// The bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, SerializeError> {
        let mut bytes = Vec::new();
        self.serialize(&mut bytes)?;
        Ok(bytes)
    }

    /// The bytes in base64, as the RPCs give them.
    pub fn to_base64(&self) -> Result<String, SerializeError> {
        Ok(encode_base64(&self.to_bytes()?))
    }
}
