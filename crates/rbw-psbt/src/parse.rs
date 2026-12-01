//! Reading a PSBT: `Unserialize` of the three maps (`core:src/psbt.h:559-934`, `:1067-1234`, `:1350-1614`),
//! `DecodeBase64PSBT` and `DecodeRawPSBT` (`core:src/psbt.cpp:862-883`).
//!
//! The order of the checks is Core's: the text of an error says which came first.
//!
//! Nothing here recurses. Memory is taken for what was read and for nothing a number in the input claims. What is kept
//! can be larger than what was read, as in Core: an output that takes 10 bytes is an object of some 250, and an empty
//! witness element of one byte is a vector of 24. The caller bounds the size of the input, as the RPC server does with
//! its limit on a request.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use rbw_coreutil::decode_base64;
use rbw_keys::bip32::{EXTKEY_WITH_VERSION_SIZE, KeyOriginInfo};
use rbw_keys::ecdsa_der::{is_defined_hashtype_signature, is_valid_signature_encoding};
use rbw_keys::pubkey::{COMPRESSED_SIZE, SIZE};
use rbw_keys::serialize::{DeserializeError, Reader};
use rbw_keys::signature_data::{MuSig2Participants, SigPair, TapKeyOrigins};
use rbw_keys::taproot::{CONTROL_MAX_NODE_COUNT, LEAF_MASK};
use rbw_keys::taproot_builder::{ControlBlock, LeafScript};
use rbw_keys::{ExtPubKey, PubKey, Transaction, TxOut, Txid, XOnlyPubKey};

use crate::error::{DecodeError, MapKind, ParseError};
use crate::fields::{
    GlobalXpub, ProprietaryRecords, PsbtProprietary, PsbtVersion, TapTree, TxModifiable,
    UnknownRecords,
};
use crate::input::PsbtInput;
use crate::output::PsbtOutput;
use crate::psbt::PartiallySignedTransaction;
use crate::record::{MAGIC, global, input, output};

/// `MUSIG2_PUBNONCE_SIZE` (`core:src/musig.h:18`).
const MUSIG2_PUB_NONCE_SIZE: usize = 66;

/// `LOCKTIME_THRESHOLD` (`core:src/script/script.h:48`): a lock time below it is a height, any other a time.
const LOCKTIME_THRESHOLD: u32 = 500_000_000;

/// The sizes of a key that names a MuSig2 participant, with and without a leaf hash, and the type byte.
const MUSIG2_IDENTIFIER_SIZES: [usize; 2] = [2 * COMPRESSED_SIZE + 1, 2 * COMPRESSED_SIZE + 32 + 1];

type Parsed<T> = Result<T, ParseError>;

fn invalid<T>(text: &'static str) -> Parsed<T> {
    Err(ParseError::Invalid(text))
}

/// Refuses a field of version 2 in version 0.
fn not_in_v0(version: PsbtVersion, text: &'static str) -> Parsed<()> {
    if version < PsbtVersion::V2 {
        return invalid(text);
    }
    Ok(())
}

/// `DecodeBase64PSBT` (`core:src/psbt.cpp:862-869`).
pub fn decode_base64_psbt(base64: &str) -> Result<PartiallySignedTransaction, DecodeError> {
    let bytes = decode_base64(base64).ok_or(DecodeError::InvalidBase64)?;
    decode_raw_psbt(&bytes)
}

/// `DecodeRawPSBT` (`core:src/psbt.cpp:871-883`): the bytes are a PSBT and nothing else.
pub fn decode_raw_psbt(bytes: &[u8]) -> Result<PartiallySignedTransaction, DecodeError> {
    let mut reader = Reader::new(bytes);
    let psbt = PartiallySignedTransaction::unserialize(&mut reader).map_err(DecodeError::Parse)?;
    if !reader.is_empty() {
        return Err(DecodeError::ExtraData);
    }
    Ok(psbt)
}

/// A length and that many bytes, where they are.
fn bytes<'a>(reader: &mut Reader<'a>) -> Parsed<&'a [u8]> {
    let len = reader.compact_size()?;
    let len = usize::try_from(len).map_err(|_| DeserializeError::SizeTooLarge)?;
    Ok(reader.take(len)?)
}

/// `UnserializeFromVector` (`core:src/psbt.h:126-137`). The object is read from what follows the length, however far it
/// reaches, and then the length is compared.
fn from_vector<'a, T>(
    reader: &mut Reader<'a>,
    read: impl FnOnce(&mut Reader<'a>) -> Result<T, DeserializeError>,
) -> Parsed<T> {
    let expected = reader.compact_size()?;
    let before = reader.remaining();
    let object = read(reader)?;
    let len = before.saturating_sub(reader.remaining());
    if u64::try_from(len) != Ok(expected) {
        return invalid("Size of value was not the stated size");
    }
    Ok(object)
}

/// The key of a record.
struct Record<'a> {
    /// All of it.
    key: &'a [u8],
    /// The type.
    kind: u64,
    /// What follows the type.
    rest: Reader<'a>,
}

impl Record<'_> {
    /// `ExpectedKeySize` (`core:src/psbt.h:274-278`).
    fn expect_size(&self, name: &'static str, expected: usize) -> Parsed<()> {
        if self.key.len() == expected {
            Ok(())
        } else {
            Err(ParseError::KeySize { expected, name })
        }
    }

    /// The type as a byte. No type Core knows is above that, and those above are no byte.
    fn byte(&self) -> Option<u8> {
        u8::try_from(self.kind).ok()
    }

    /// The key without its first byte. Types that are known are one byte.
    fn data(&self) -> &[u8] {
        self.key.get(1..).unwrap_or_default()
    }

    /// The key without its first byte, for a key whose size was checked.
    fn array<const N: usize>(&self) -> Parsed<[u8; N]> {
        Ok(Reader::new(self.data()).array()?)
    }

    /// A proprietary record (`core:src/psbt.h:900-910`).
    fn proprietary(mut self, reader: &mut Reader<'_>) -> Parsed<PsbtProprietary> {
        let identifier = self.rest.bytes()?;
        let subtype = self.rest.compact_size()?;
        Ok(PsbtProprietary {
            subtype,
            identifier,
            key: self.key.to_vec(),
            value: reader.bytes()?,
        })
    }
}

/// The keys of one map.
struct Keys<'a> {
    map: MapKind,
    seen: BTreeSet<&'a [u8]>,
}

impl<'a> Keys<'a> {
    fn of(map: MapKind) -> Self {
        Self {
            map,
            seen: BTreeSet::new(),
        }
    }

    /// The next record's key; `None` at the separator. Core's loop and its check behind the loop
    /// (`core:src/psbt.h:567-590`, `:921-923`).
    fn next(&mut self, reader: &mut Reader<'a>) -> Parsed<Option<Record<'a>>> {
        if reader.is_empty() {
            return invalid(match self.map {
                MapKind::Global => "Separator is missing at the end of the global map",
                MapKind::Input => "Separator is missing at the end of an input map",
                MapKind::Output => "Separator is missing at the end of an output map",
            });
        }
        let key = bytes(reader)?;
        if key.is_empty() {
            return Ok(None);
        }
        if !self.seen.insert(key) {
            return Err(ParseError::DuplicateKey {
                map: self.map,
                key: key.to_vec(),
            });
        }
        let mut rest = Reader::new(key);
        let kind = rest.compact_size()?;
        Ok(Some(Record { key, kind, rest }))
    }
}

/// `DeserializeKeyOrigin` (`core:src/psbt.h:140-156`).
fn key_origin(reader: &mut Reader<'_>, length: u64) -> Parsed<KeyOriginInfo> {
    if !length.is_multiple_of(4) || length == 0 {
        return invalid("Invalid length for HD key path");
    }
    let fingerprint = reader.array()?;
    let mut path = Vec::new();
    for _ in 1..length / 4 {
        path.push(reader.u32()?);
    }
    Ok(KeyOriginInfo { fingerprint, path })
}

/// `DeserializeHDKeypath` (`core:src/psbt.h:159-163`).
fn hd_keypath(reader: &mut Reader<'_>) -> Parsed<KeyOriginInfo> {
    let length = reader.compact_size()?;
    key_origin(reader, length)
}

/// A public key that is the whole key of a record. `size_text` is what Core says of a size that no public key has.
fn whole_pub_key(record: &Record<'_>, size_text: &'static str) -> Parsed<PubKey> {
    let data = record.data();
    if data.len() != SIZE && data.len() != COMPRESSED_SIZE {
        return invalid(size_text);
    }
    let key = PubKey::from_slice(data);
    if !key.is_fully_valid() {
        return invalid("Invalid pubkey");
    }
    Ok(key)
}

/// `DeserializeHDKeypaths` (`core:src/psbt.h:166-184`).
fn hd_keypath_record(
    record: &Record<'_>,
    reader: &mut Reader<'_>,
) -> Parsed<(PubKey, KeyOriginInfo)> {
    let key = whole_pub_key(
        record,
        "Size of key was not the expected size for the type BIP32 keypath",
    )?;
    Ok((key, hd_keypath(reader)?))
}

/// The value of a taproot key path (`core:src/psbt.h:836-846`, `:1180-1190`): a set of leaf hashes and, in what is left of
/// the stated length, the origin. A hash that is there twice is kept once.
fn tap_bip32_path(
    record: &Record<'_>,
    reader: &mut Reader<'_>,
    paths: &mut TapKeyOrigins,
    length_text: &'static str,
) -> Parsed<()> {
    let key = XOnlyPubKey(record.array()?);
    let length = reader.compact_size()?;
    let before = reader.remaining();
    let mut leaf_hashes = BTreeSet::new();
    for _ in 0..reader.compact_size()? {
        leaf_hashes.insert(reader.array()?);
    }
    let hashes_length = u64::try_from(before.saturating_sub(reader.remaining())).ok();
    let Some(origin_length) = hashes_length.and_then(|hashes| length.checked_sub(hashes)) else {
        return invalid(length_text);
    };
    let origin = key_origin(reader, origin_length)?;
    paths.entry(key).or_insert((leaf_hashes, origin));
    Ok(())
}

/// A compressed key that has to be a point.
fn compressed(bytes: &[u8; COMPRESSED_SIZE], text: &'static str) -> Parsed<PubKey> {
    let key = PubKey::from_slice(bytes);
    if !key.is_fully_valid() {
        return invalid(text);
    }
    Ok(key)
}

/// The texts of `DeserializeMuSig2ParticipantPubkeys` with their context.
struct ParticipantTexts {
    aggregate: &'static str,
    participant: &'static str,
    size: &'static str,
}

const INPUT_PARTICIPANTS: ParticipantTexts = ParticipantTexts {
    aggregate: "Input musig2 aggregate pubkey is invalid",
    participant: "Input musig2 participant pubkey is invalid",
    size: "Input musig2 participants pubkeys value size is not a multiple of 33",
};

const OUTPUT_PARTICIPANTS: ParticipantTexts = ParticipantTexts {
    aggregate: "Output musig2 aggregate pubkey is invalid",
    participant: "Output musig2 participant pubkey is invalid",
    size: "Output musig2 participants pubkeys value size is not a multiple of 33",
};

/// `DeserializeMuSig2ParticipantPubkeys` (`core:src/psbt.h:217-246`).
fn musig2_participants(
    record: &mut Record<'_>,
    reader: &mut Reader<'_>,
    participants: &mut MuSig2Participants,
    texts: &ParticipantTexts,
) -> Parsed<()> {
    let aggregate = compressed(&record.rest.array()?, texts.aggregate)?;
    let (keys, rest) = bytes(reader)?.as_chunks::<COMPRESSED_SIZE>();
    let keys: Parsed<Vec<PubKey>> = keys
        .iter()
        .map(|key| compressed(key, texts.participant))
        .collect();
    let keys = keys?;
    if !rest.is_empty() {
        return invalid(texts.size);
    }
    participants.entry(aggregate).or_insert(keys);
    Ok(())
}

/// `DeserializeMuSig2ParticipantDataIdentifier` (`core:src/psbt.h:248-272`): the participant, and the aggregate key with the
/// leaf hash. A leaf hash of zeros is the same as none.
fn musig2_identifier(record: &mut Record<'_>) -> Parsed<(PubKey, (PubKey, [u8; 32]))> {
    let participant = record.rest.array()?;
    let aggregate = record.rest.array()?;
    let aggregate = compressed(&aggregate, "musig2 aggregate pubkey is invalid")?;
    let participant = compressed(&participant, "musig2 participant pubkey is invalid")?;
    let leaf_hash = if record.rest.is_empty() {
        [0; 32]
    } else {
        record.rest.array()?
    };
    Ok((participant, (aggregate, leaf_hash)))
}

/// A signature of 64 or 65 bytes.
fn schnorr_signature(
    reader: &mut Reader<'_>,
    shorter: &'static str,
    longer: &'static str,
) -> Parsed<Vec<u8>> {
    let signature = bytes(reader)?;
    if signature.len() < 64 {
        return invalid(shorter);
    }
    if signature.len() > 65 {
        return invalid(longer);
    }
    Ok(signature.to_vec())
}

impl PsbtInput {
    /// `Unserialize` (`core:src/psbt.h:558-934`) into a new input.
    fn read(&mut self, reader: &mut Reader<'_>) -> Parsed<()> {
        let mut found_prev_txid = false;
        let mut found_prev_out = false;
        let mut keys = Keys::of(MapKind::Input);
        while let Some(mut record) = keys.next(reader)? {
            match record.byte() {
                Some(input::NON_WITNESS_UTXO) => {
                    record.expect_size("Input Non-witness UTXO", 1)?;
                    let transaction =
                        from_vector(reader, |reader| Transaction::unserialize(reader, true))?;
                    self.non_witness_utxo = Some(Arc::new(transaction));
                }
                Some(input::WITNESS_UTXO) => {
                    record.expect_size("Input Witness UTXO", 1)?;
                    self.witness_utxo = from_vector(reader, TxOut::unserialize)?;
                }
                Some(input::PARTIAL_SIG) => {
                    let pub_key = whole_pub_key(
                        &record,
                        "Size of key was not the expected size for the type partial signature pubkey",
                    )?;
                    let signature = bytes(reader)?;
                    // `CheckSignatureEncoding` with DERSIG and STRICTENC (`core:src/script/interpreter.cpp:211-226`), which
                    // takes an empty signature.
                    if signature.is_empty()
                        || !is_valid_signature_encoding(signature)
                        || !is_defined_hashtype_signature(signature)
                    {
                        return invalid("Signature is not a valid encoding");
                    }
                    self.partial_sigs
                        .entry(pub_key.id())
                        .or_insert_with(|| SigPair {
                            pub_key,
                            signature: signature.to_vec(),
                        });
                }
                Some(input::SIGHASH) => {
                    record.expect_size("Input Sighash Type", 1)?;
                    let sighash_type = from_vector(reader, Reader::array)?;
                    self.sighash_type = Some(i32::from_le_bytes(sighash_type));
                }
                Some(input::REDEEM_SCRIPT) => {
                    record.expect_size("Input redeemScript", 1)?;
                    self.redeem_script = bytes(reader)?.into();
                }
                Some(input::WITNESS_SCRIPT) => {
                    record.expect_size("Input witnessScript", 1)?;
                    self.witness_script = bytes(reader)?.into();
                }
                Some(input::BIP32_DERIVATION) => {
                    let (key, origin) = hd_keypath_record(&record, reader)?;
                    self.hd_keypaths.entry(key).or_insert(origin);
                }
                Some(input::SCRIPT_SIG) => {
                    record.expect_size("Input Final scriptSig", 1)?;
                    self.final_script_sig = bytes(reader)?.into();
                }
                Some(input::SCRIPT_WITNESS) => {
                    record.expect_size("Input Final scriptWitness", 1)?;
                    self.final_script_witness =
                        from_vector(reader, |reader| reader.vector(Reader::bytes))?;
                }
                Some(input::RIPEMD160) => {
                    record.expect_size("Input RIPEMD160 Preimage", 20 + 1)?;
                    let preimage = reader.bytes()?;
                    self.ripemd160_preimages
                        .entry(record.array()?)
                        .or_insert(preimage);
                }
                Some(input::SHA256) => {
                    record.expect_size("Input SHA256 Preimage", 32 + 1)?;
                    let preimage = reader.bytes()?;
                    self.sha256_preimages
                        .entry(record.array()?)
                        .or_insert(preimage);
                }
                Some(input::HASH160) => {
                    record.expect_size("Input Hash160 Preimage", 20 + 1)?;
                    let preimage = reader.bytes()?;
                    self.hash160_preimages
                        .entry(record.array()?)
                        .or_insert(preimage);
                }
                Some(input::HASH256) => {
                    record.expect_size("Input Hash256 Preimage", 32 + 1)?;
                    let preimage = reader.bytes()?;
                    self.hash256_preimages
                        .entry(record.array()?)
                        .or_insert(preimage);
                }
                Some(input::PREVIOUS_TXID) => {
                    record.expect_size("Input Previous TXID", 1)?;
                    not_in_v0(self.version(), "Previous txid is not allowed in PSBTv0")?;
                    self.prev_txid = Txid(from_vector(reader, Reader::array)?);
                    found_prev_txid = true;
                }
                Some(input::OUTPUT_INDEX) => {
                    record.expect_size("Input Previous Output's Index", 1)?;
                    not_in_v0(
                        self.version(),
                        "Previous output's index is not allowed in PSBTv0",
                    )?;
                    self.prev_out = from_vector(reader, Reader::u32)?;
                    found_prev_out = true;
                }
                Some(input::SEQUENCE) => {
                    record.expect_size("Input Sequence", 1)?;
                    not_in_v0(self.version(), "Sequence is not allowed in PSBTv0")?;
                    self.sequence = Some(from_vector(reader, Reader::u32)?);
                }
                Some(input::REQUIRED_TIME_LOCKTIME) => {
                    record.expect_size("Input Required Time Based Locktime", 1)?;
                    not_in_v0(
                        self.version(),
                        "Required time based locktime is not allowed in PSBTv0",
                    )?;
                    let lock_time = from_vector(reader, Reader::u32)?;
                    if lock_time < LOCKTIME_THRESHOLD {
                        return invalid(
                            "Required time based locktime is invalid (less than 500000000)",
                        );
                    }
                    self.time_locktime = Some(lock_time);
                }
                Some(input::REQUIRED_HEIGHT_LOCKTIME) => {
                    record.expect_size("Input Required Height Based Locktime", 1)?;
                    not_in_v0(
                        self.version(),
                        "Required height based locktime is not allowed in PSBTv0",
                    )?;
                    let lock_time = from_vector(reader, Reader::u32)?;
                    if lock_time >= LOCKTIME_THRESHOLD {
                        return invalid(
                            "Required height based locktime is invalid (greater than or equal to 500000000)",
                        );
                    }
                    if lock_time == 0 {
                        return invalid("Required height based locktime is invalid (0)");
                    }
                    self.height_locktime = Some(lock_time);
                }
                Some(input::TAP_KEY_SIG) => {
                    record.expect_size("Input Taproot Key Path Signature", 1)?;
                    self.tap_key_sig = schnorr_signature(
                        reader,
                        "Input Taproot key path signature is shorter than 64 bytes",
                        "Input Taproot key path signature is longer than 65 bytes",
                    )?;
                }
                Some(input::TAP_SCRIPT_SIG) => {
                    record.expect_size("Input Taproot Script Path Signature", 65)?;
                    let key = XOnlyPubKey(record.rest.array()?);
                    let leaf_hash = record.rest.array()?;
                    let signature = schnorr_signature(
                        reader,
                        "Input Taproot script path signature is shorter than 64 bytes",
                        "Input Taproot script path signature is longer than 65 bytes",
                    )?;
                    self.tap_script_sigs
                        .entry((key, leaf_hash))
                        .or_insert(signature);
                }
                Some(input::TAP_LEAF_SCRIPT) => {
                    if record.key.len() < 34 {
                        return invalid("Input Taproot leaf script key is not at least 34 bytes");
                    }
                    if record.key.len() % 32 != 2 {
                        return invalid(
                            "Input Taproot leaf script key's control block size is not valid",
                        );
                    }
                    let Some((leaf_version, script)) = bytes(reader)?.split_last() else {
                        return invalid("Input Taproot leaf script must be at least 1 byte");
                    };
                    self.tap_scripts
                        .entry((LeafScript(script.to_vec()), *leaf_version))
                        .or_default()
                        .insert(ControlBlock(record.data().to_vec()));
                }
                Some(input::TAP_BIP32_DERIVATION) => {
                    record.expect_size("Input Taproot BIP32 Keypath", 33)?;
                    tap_bip32_path(
                        &record,
                        reader,
                        &mut self.tap_bip32_paths,
                        "Input Taproot BIP32 keypath has an invalid length",
                    )?;
                }
                Some(input::TAP_INTERNAL_KEY) => {
                    record.expect_size("Input Taproot Internal Key", 1)?;
                    self.tap_internal_key = XOnlyPubKey(from_vector(reader, Reader::array)?);
                }
                Some(input::TAP_MERKLE_ROOT) => {
                    record.expect_size("Input Taproot Merkle Root", 1)?;
                    self.tap_merkle_root = from_vector(reader, Reader::array)?;
                }
                Some(input::MUSIG2_PARTICIPANT_PUBKEYS) => {
                    record.expect_size("Input MuSig2 Participants Pubkeys", COMPRESSED_SIZE + 1)?;
                    musig2_participants(
                        &mut record,
                        reader,
                        &mut self.musig2_participants,
                        &INPUT_PARTICIPANTS,
                    )?;
                }
                Some(input::MUSIG2_PUB_NONCE) => {
                    if !MUSIG2_IDENTIFIER_SIZES.contains(&record.key.len()) {
                        return invalid(
                            "Input musig2 pubnonce key is not expected size of 67 or 99 bytes",
                        );
                    }
                    let (participant, aggregate) = musig2_identifier(&mut record)?;
                    let pub_nonce = bytes(reader)?;
                    if pub_nonce.len() != MUSIG2_PUB_NONCE_SIZE {
                        return invalid("Input musig2 pubnonce value is not 66 bytes");
                    }
                    self.musig2_pub_nonces
                        .entry(aggregate)
                        .or_default()
                        .entry(participant)
                        .or_insert_with(|| pub_nonce.to_vec());
                }
                Some(input::MUSIG2_PARTIAL_SIG) => {
                    if !MUSIG2_IDENTIFIER_SIZES.contains(&record.key.len()) {
                        return invalid(
                            "Input musig2 partial sig key is not expected size of 67 or 99 bytes",
                        );
                    }
                    let (participant, aggregate) = musig2_identifier(&mut record)?;
                    let partial_sig = from_vector(reader, Reader::array)?;
                    self.musig2_partial_sigs
                        .entry(aggregate)
                        .or_default()
                        .entry(participant)
                        .or_insert(partial_sig);
                }
                Some(input::PROPRIETARY) => {
                    self.proprietary.insert(record.proprietary(reader)?);
                }
                _ => {
                    self.unknown.insert(record.key.to_vec(), reader.bytes()?);
                }
            }
        }
        if self.version() >= PsbtVersion::V2 {
            if !found_prev_txid {
                return invalid("Previous TXID is required in PSBTv2");
            }
            if !found_prev_out {
                return invalid("Previous output's index is required in PSBTv2");
            }
        }
        Ok(())
    }

    /// "Make sure the non-witness utxo matches the outpoint" (`core:src/psbt.h:1573-1591`).
    fn check_non_witness_utxo(&self) -> Parsed<()> {
        let Some(transaction) = &self.non_witness_utxo else {
            return Ok(());
        };
        if transaction.txid() != self.prev_txid {
            return invalid("Non-witness UTXO does not match outpoint hash");
        }
        if !usize::try_from(self.prev_out).is_ok_and(|index| index < transaction.outputs.len()) {
            return invalid("Input specifies output index that does not exist");
        }
        Ok(())
    }
}

/// The leaves of `PSBT_OUT_TAP_TREE` (`core:src/psbt.h:1145-1175`). Core builds and hashes the tree to see whether it is
/// one; the depths alone decide that.
fn tap_tree(reader: &mut Reader<'_>) -> Parsed<TapTree> {
    let mut tree = Reader::new(bytes(reader)?);
    if tree.is_empty() {
        return invalid("Output Taproot tree must not be empty");
    }
    let mut leaves = Vec::new();
    while !tree.is_empty() {
        let depth = tree.u8()?;
        let leaf_version = tree.u8()?;
        let script = LeafScript(tree.bytes()?);
        if usize::from(depth) > CONTROL_MAX_NODE_COUNT {
            return invalid("Output Taproot tree has as leaf greater than Taproot maximum depth");
        }
        if leaf_version & !LEAF_MASK != 0 {
            return invalid("Output Taproot tree has a leaf with an invalid leaf version");
        }
        leaves.push((depth, leaf_version, script));
    }
    TapTree::new(leaves).ok_or(ParseError::Invalid("Output Taproot tree is malformed"))
}

impl PsbtOutput {
    /// `Unserialize` (`core:src/psbt.h:1066-1234`) into a new output.
    fn read(&mut self, reader: &mut Reader<'_>) -> Parsed<()> {
        let mut found_amount = false;
        let mut found_script = false;
        let mut keys = Keys::of(MapKind::Output);
        while let Some(mut record) = keys.next(reader)? {
            match record.byte() {
                Some(output::REDEEM_SCRIPT) => {
                    record.expect_size("Output redeemScript", 1)?;
                    self.redeem_script = bytes(reader)?.into();
                }
                Some(output::WITNESS_SCRIPT) => {
                    record.expect_size("Output witnessScript", 1)?;
                    self.witness_script = bytes(reader)?.into();
                }
                Some(output::BIP32_DERIVATION) => {
                    let (key, origin) = hd_keypath_record(&record, reader)?;
                    self.hd_keypaths.entry(key).or_insert(origin);
                }
                Some(output::AMOUNT) => {
                    record.expect_size("Output Amount", 1)?;
                    not_in_v0(self.version(), "Output amount is not allowed in PSBTv0")?;
                    self.amount = from_vector(reader, Reader::i64)?;
                    found_amount = true;
                }
                Some(output::SCRIPT) => {
                    record.expect_size("Output Script", 1)?;
                    not_in_v0(self.version(), "Output script is not allowed in PSBTv0")?;
                    self.script = bytes(reader)?.into();
                    found_script = true;
                }
                Some(output::TAP_INTERNAL_KEY) => {
                    record.expect_size("Output Taproot Internal Key", 1)?;
                    self.tap_internal_key = XOnlyPubKey(from_vector(reader, Reader::array)?);
                }
                Some(output::TAP_TREE) => {
                    record.expect_size("Output Taproot Tree Key", 1)?;
                    self.tap_tree = tap_tree(reader)?;
                }
                Some(output::TAP_BIP32_DERIVATION) => {
                    record.expect_size("Output Taproot BIP32 Keypath", 33)?;
                    tap_bip32_path(
                        &record,
                        reader,
                        &mut self.tap_bip32_paths,
                        "Output Taproot BIP32 keypath has an invalid length",
                    )?;
                }
                Some(output::MUSIG2_PARTICIPANT_PUBKEYS) => {
                    record
                        .expect_size("Output MuSig2 Participants Pubkeys", COMPRESSED_SIZE + 1)?;
                    musig2_participants(
                        &mut record,
                        reader,
                        &mut self.musig2_participants,
                        &OUTPUT_PARTICIPANTS,
                    )?;
                }
                Some(output::PROPRIETARY) => {
                    self.proprietary.insert(record.proprietary(reader)?);
                }
                _ => {
                    self.unknown.insert(record.key.to_vec(), reader.bytes()?);
                }
            }
        }
        if self.version() >= PsbtVersion::V2 {
            if !found_amount {
                return invalid("Output amount is required in PSBTv2");
            }
            if !found_script {
                return invalid("Output script is required in PSBTv2");
            }
        }
        Ok(())
    }
}

/// The global map as it was read.
#[derive(Default)]
struct Globals {
    tx: Option<Transaction>,
    tx_version: Option<u32>,
    fallback_locktime: Option<u32>,
    input_count: Option<u64>,
    output_count: Option<u64>,
    version: Option<u32>,
    /// Everything that is kept as it is.
    kept: Kept,
}

/// The part of the global map that is the same in both versions.
#[derive(Default)]
struct Kept {
    xpubs: BTreeMap<KeyOriginInfo, BTreeSet<GlobalXpub>>,
    tx_modifiable: Option<TxModifiable>,
    unknown: UnknownRecords,
    proprietary: ProprietaryRecords,
}

/// What the inputs and outputs are read by: in version 0 the unsigned transaction, in version 2 their number.
enum Shape {
    V0(Transaction),
    V2 {
        tx_version: u32,
        fallback_locktime: Option<u32>,
        inputs: u64,
        outputs: u64,
    },
}

impl Globals {
    /// The global map (`core:src/psbt.h:1370-1512`).
    fn read(reader: &mut Reader<'_>) -> Parsed<Self> {
        let mut globals = Self::default();
        let mut keys = Keys::of(MapKind::Global);
        while let Some(record) = keys.next(reader)? {
            match record.byte() {
                Some(global::UNSIGNED_TX) => {
                    record.expect_size("Global Unsigned TX", 1)?;
                    let tx = from_vector(reader, |reader| Transaction::unserialize(reader, false))?;
                    if tx
                        .inputs
                        .iter()
                        .any(|input| !input.script_sig.is_empty() || !input.witness.is_empty())
                    {
                        return invalid(
                            "Unsigned tx does not have empty scriptSigs and scriptWitnesses.",
                        );
                    }
                    globals.tx = Some(tx);
                }
                Some(global::TX_VERSION) => {
                    record.expect_size("Global Transaction Version", 1)?;
                    globals.tx_version = Some(from_vector(reader, Reader::u32)?);
                }
                Some(global::FALLBACK_LOCKTIME) => {
                    record.expect_size("Global Fallback Locktime", 1)?;
                    globals.fallback_locktime = Some(from_vector(reader, Reader::u32)?);
                }
                Some(global::INPUT_COUNT) => {
                    record.expect_size("Global Input Count", 1)?;
                    globals.input_count = Some(from_vector(reader, Reader::compact_size)?);
                }
                Some(global::OUTPUT_COUNT) => {
                    record.expect_size("Global Output Count", 1)?;
                    globals.output_count = Some(from_vector(reader, Reader::compact_size)?);
                }
                Some(global::TX_MODIFIABLE) => {
                    record.expect_size("Global TX Modifiable Flags", 1)?;
                    let flags = from_vector(reader, Reader::u8)?;
                    globals.kept.tx_modifiable = Some(TxModifiable(flags));
                }
                Some(global::XPUB) => {
                    record.expect_size("Global XPUB", EXTKEY_WITH_VERSION_SIZE + 1)?;
                    let xpub = ExtPubKey::decode_with_version(&record.array()?)
                        .and_then(GlobalXpub::new)
                        .ok_or(ParseError::Invalid("Invalid pubkey"))?;
                    let origin = hd_keypath(reader)?;
                    globals.kept.xpubs.entry(origin).or_default().insert(xpub);
                }
                Some(global::VERSION) => {
                    record.expect_size("Global PSBT Version", 1)?;
                    let version = from_vector(reader, Reader::u32)?;
                    // `PSBT_HIGHEST_VERSION` (`core:src/psbt.h:97`).
                    if version > PsbtVersion::V2.number() {
                        return invalid("Unsupported version number");
                    }
                    globals.version = Some(version);
                }
                Some(global::PROPRIETARY) => {
                    globals.kept.proprietary.insert(record.proprietary(reader)?);
                }
                _ => {
                    globals
                        .kept
                        .unknown
                        .insert(record.key.to_vec(), reader.bytes()?);
                }
            }
        }
        Ok(globals)
    }

    /// "Check PSBT version constraints" (`core:src/psbt.h:1514-1561`).
    fn check(self) -> Parsed<(Shape, Kept)> {
        let Some(version) = PsbtVersion::from_number(self.version.unwrap_or(0)) else {
            // 1 is the only other one that was read.
            return invalid("There is no PSBT version 1");
        };
        let shape = match version {
            PsbtVersion::V0 => {
                let Some(tx) = self.tx else {
                    return invalid("No unsigned transaction was provided");
                };
                if self.tx_version.is_some() {
                    return invalid("PSBT_GLOBAL_TX_VERSION is not allowed in PSBTv0");
                }
                if self.fallback_locktime.is_some() {
                    return invalid("PSBT_GLOBAL_FALLBACK_LOCKTIME is not allowed in PSBTv0");
                }
                if self.input_count.is_some() {
                    return invalid("PSBT_GLOBAL_INPUT_COUNT is not allowed in PSBTv0");
                }
                if self.output_count.is_some() {
                    return invalid("PSBT_GLOBAL_OUTPUT_COUNT is not allowed in PSBTv0");
                }
                if self.kept.tx_modifiable.is_some() {
                    return invalid("PSBT_GLOBAL_TX_MODIFIABLE is not allowed in PSBTv0");
                }
                Shape::V0(tx)
            }
            PsbtVersion::V2 => {
                let Some(tx_version) = self.tx_version else {
                    return invalid("PSBT_GLOBAL_TX_VERSION is required in PSBTv2");
                };
                let Some(inputs) = self.input_count else {
                    return invalid("PSBT_GLOBAL_INPUT_COUNT is required in PSBTv2");
                };
                let Some(outputs) = self.output_count else {
                    return invalid("PSBT_GLOBAL_OUTPUT_COUNT is required in PSBTv2");
                };
                if self.tx.is_some() {
                    return invalid("PSBT_GLOBAL_UNSIGNED_TX is not allowed in PSBTv2");
                }
                Shape::V2 {
                    tx_version,
                    fallback_locktime: self.fallback_locktime,
                    inputs,
                    outputs,
                }
            }
        };
        Ok((shape, self.kept))
    }
}

/// The input maps (`core:src/psbt.h:1563-1597`), one for each input that `new` gives.
fn read_inputs(
    reader: &mut Reader<'_>,
    new: impl IntoIterator<Item = PsbtInput>,
    count: u64,
) -> Parsed<Vec<PsbtInput>> {
    let mut inputs = Vec::new();
    for mut input in new {
        if reader.is_empty() {
            break;
        }
        input.read(reader)?;
        input.check_non_witness_utxo()?;
        inputs.push(input);
    }
    if u64::try_from(inputs.len()) != Ok(count) {
        return invalid("Inputs provided does not match the number of inputs in transaction.");
    }
    Ok(inputs)
}

/// The output maps (`core:src/psbt.h:1599-1613`).
fn read_outputs(
    reader: &mut Reader<'_>,
    new: impl IntoIterator<Item = PsbtOutput>,
    count: u64,
) -> Parsed<Vec<PsbtOutput>> {
    let mut outputs = Vec::new();
    for mut output in new {
        if reader.is_empty() {
            break;
        }
        output.read(reader)?;
        outputs.push(output);
    }
    if u64::try_from(outputs.len()) != Ok(count) {
        return invalid("Outputs provided does not match the number of outputs in transaction.");
    }
    Ok(outputs)
}

/// The number of elements, as one is stated.
fn count<T>(elements: &[T]) -> u64 {
    u64::try_from(elements.len()).unwrap_or(u64::MAX)
}

/// `new`, at most `count` times.
fn repeat<T>(count: u64, new: impl Fn() -> T) -> impl Iterator<Item = T> {
    (0..count).map(move |_| new())
}

impl PartiallySignedTransaction {
    /// `Unserialize` (`core:src/psbt.h:1349-1614`). What follows the PSBT is left in the reader.
    pub fn unserialize(reader: &mut Reader<'_>) -> Result<Self, ParseError> {
        if reader.array::<5>()? != MAGIC {
            return invalid("Invalid PSBT magic bytes");
        }
        let (shape, kept) = Globals::read(reader)?.check()?;
        let (version, tx_version, fallback_locktime, inputs, outputs) = match shape {
            Shape::V0(tx) => {
                let version = PsbtVersion::V0;
                let counts = (count(&tx.inputs), count(&tx.outputs));
                let new = tx.inputs.into_iter().map(|input| {
                    PsbtInput::new(
                        version,
                        input.prevout.txid,
                        input.prevout.index,
                        Some(input.sequence),
                    )
                });
                let inputs = read_inputs(reader, new, counts.0)?;
                let new = tx
                    .outputs
                    .into_iter()
                    .map(|output| PsbtOutput::new(version, output.value, output.script_pub_key));
                let outputs = read_outputs(reader, new, counts.1)?;
                (version, tx.version, Some(tx.lock_time), inputs, outputs)
            }
            Shape::V2 {
                tx_version,
                fallback_locktime,
                inputs,
                outputs,
            } => {
                let version = PsbtVersion::V2;
                let new = repeat(inputs, || PsbtInput::new(version, Txid::default(), 0, None));
                let inputs = read_inputs(reader, new, inputs)?;
                let new = repeat(outputs, || PsbtOutput::new(version, 0, Vec::new().into()));
                let outputs = read_outputs(reader, new, outputs)?;
                (version, tx_version, fallback_locktime, inputs, outputs)
            }
        };
        Ok(Self {
            version,
            xpubs: kept.xpubs,
            tx_modifiable: kept.tx_modifiable,
            inputs,
            outputs,
            unknown: kept.unknown,
            proprietary: kept.proprietary,
            tx_version,
            fallback_locktime,
        })
    }
}
