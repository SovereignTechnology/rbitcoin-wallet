//! What signatures sign: `SignatureHash` and `SignatureHashSchnorr` (`core:src/script/interpreter.cpp:1262-1687`), and
//! `FindAndDelete`.

use crate::hash::{HashWriter, sha256};
use crate::opcode::{OP_1, OP_CODESEPARATOR};
use crate::script::{Ops, Script};
use crate::serialize::{Sink, write_bytes, write_length};
use crate::transaction::{Transaction, TxOut};

/// `SIGHASH_DEFAULT` (`core:src/script/interpreter.h:37`): taproot only, when a signature has no hash type byte.
pub const SIGHASH_DEFAULT: u8 = 0;

/// `SIGHASH_ALL` (`core:src/script/interpreter.h:32`).
pub const SIGHASH_ALL: u8 = 1;

/// `SIGHASH_NONE` (`core:src/script/interpreter.h:33`).
pub const SIGHASH_NONE: u8 = 2;

/// `SIGHASH_SINGLE` (`core:src/script/interpreter.h:34`).
pub const SIGHASH_SINGLE: u8 = 3;

/// `SIGHASH_ANYONECANPAY` (`core:src/script/interpreter.h:35`): added to one of the others.
pub const SIGHASH_ANYONECANPAY: u8 = 0x80;

/// `SIGHASH_OUTPUT_MASK` (`core:src/script/interpreter.h:38`).
const SIGHASH_OUTPUT_MASK: u8 = 3;

/// `SighashFromStr` (`core:src/core_io.cpp:264-281`): the hash type by its name in an RPC. The error is Core's text.
pub fn sighash_from_str(name: &str) -> Result<u8, String> {
    Ok(match name {
        "DEFAULT" => SIGHASH_DEFAULT,
        "ALL" => SIGHASH_ALL,
        "ALL|ANYONECANPAY" => SIGHASH_ALL | SIGHASH_ANYONECANPAY,
        "NONE" => SIGHASH_NONE,
        "NONE|ANYONECANPAY" => SIGHASH_NONE | SIGHASH_ANYONECANPAY,
        "SINGLE" => SIGHASH_SINGLE,
        "SINGLE|ANYONECANPAY" => SIGHASH_SINGLE | SIGHASH_ANYONECANPAY,
        _ => return Err(format!("'{name}' is not a valid sighash parameter.")),
    })
}

/// `FindAndDelete` (`core:src/script/interpreter.cpp:239-265`): the script without each occurrence of some bytes that
/// begins where an opcode does, and how many there were. Consensus still depends on it for signatures in scripts that
/// are not segwit.
pub fn find_and_delete(script: &Script, pattern: &Script) -> (Script, usize) {
    if pattern.is_empty() {
        return (script.clone(), 0);
    }
    let bytes = script.as_bytes();
    let mut ops = script.ops();
    let mut result = Vec::with_capacity(bytes.len());
    let mut found = 0usize;
    let mut start = 0usize;
    loop {
        result.extend_from_slice(bytes.get(start..ops.position()).unwrap_or_default());
        while ops.rest().starts_with(pattern.as_bytes()) && ops.take(pattern.len()).is_some() {
            found = found.saturating_add(1);
        }
        start = ops.position();
        if ops.get_op().is_none() {
            break;
        }
    }
    if found == 0 {
        return (script.clone(), 0);
    }
    result.extend_from_slice(bytes.get(start..).unwrap_or_default());
    (Script::from(result), found)
}

/// The parts of a hash type that the ECDSA hashes look at.
#[derive(Clone, Copy)]
struct EcdsaType {
    anyone_can_pay: bool,
    single: bool,
    none: bool,
}

impl EcdsaType {
    /// `core:src/script/interpreter.cpp:1275-1279`: any 32 bits are a type; those that are not `NONE` or `SINGLE` in their
    /// low five bits are `ALL`.
    fn of(hash_type: i32) -> Self {
        Self {
            anyone_can_pay: hash_type & i32::from(SIGHASH_ANYONECANPAY) != 0,
            single: hash_type & 0x1f == i32::from(SIGHASH_SINGLE),
            none: hash_type & 0x1f == i32::from(SIGHASH_NONE),
        }
    }
}

/// `SerializeScriptCode` (`core:src/script/interpreter.cpp:1282-1302`): the script without its `OP_CODESEPARATOR`s. The
/// length that is written counts the bytes behind an opcode that cannot be read; the bytes themselves are left out, from
/// what that opcode would have pushed on.
fn serialize_script_code(sink: &mut impl Sink, script_code: &[u8]) {
    let mut separators = 0usize;
    let mut ops = Ops::new(script_code);
    while let Some((opcode, _)) = ops.get_op() {
        if opcode == OP_CODESEPARATOR {
            separators = separators.saturating_add(1);
        }
    }
    write_length(sink, script_code.len().saturating_sub(separators));
    let mut ops = Ops::new(script_code);
    let mut begin = 0usize;
    while let Some((opcode, _)) = ops.get_op() {
        if opcode == OP_CODESEPARATOR {
            let end = ops.position().saturating_sub(1);
            sink.put(script_code.get(begin..end).unwrap_or_default());
            begin = ops.position();
        }
    }
    // Where the last opcode could not be read, the position is past its size and before its data.
    sink.put(script_code.get(begin..ops.position()).unwrap_or_default());
}

/// `SignatureHash` with `SigVersion::BASE` (`core:src/script/interpreter.cpp:1263-1354`, `:1609-1687`): the hash an ECDSA
/// signature in a script that is not segwit signs.
///
/// `script_code` is what has been passed through [`find_and_delete`] for the signature, where the caller runs a script.
/// With `SIGHASH_SINGLE` and no output of the input's index, the hash is the number 1: 32 bytes of which the first is 1.
/// `None`, where Core asserts, when there is no such input.
pub fn legacy_signature_hash(
    script_code: &Script,
    transaction: &Transaction,
    input_index: usize,
    hash_type: i32,
) -> Option<[u8; 32]> {
    let own = transaction.inputs.get(input_index)?;
    let kind = EcdsaType::of(hash_type);
    if kind.single && input_index >= transaction.outputs.len() {
        // `uint256::ONE` (`core:src/script/interpreter.cpp:1616-1620`).
        let mut one = [0; 32];
        let [first, ..] = &mut one;
        *first = 1;
        return Some(one);
    }
    let mut hasher = HashWriter::new();
    hasher.put(&transaction.version.to_le_bytes());

    let serialize_own = |hasher: &mut HashWriter| {
        own.prevout.serialize(hasher);
        serialize_script_code(hasher, script_code.as_bytes());
        hasher.put(&own.sequence.to_le_bytes());
    };
    if kind.anyone_can_pay {
        write_length(&mut hasher, 1);
        serialize_own(&mut hasher);
    } else {
        write_length(&mut hasher, transaction.inputs.len());
        for (index, input) in transaction.inputs.iter().enumerate() {
            if index == input_index {
                serialize_own(&mut hasher);
                continue;
            }
            input.prevout.serialize(&mut hasher);
            // "Blank out other inputs' signatures", and "let the others update at will".
            write_length(&mut hasher, 0);
            let sequence = if kind.single || kind.none {
                0
            } else {
                input.sequence
            };
            hasher.put(&sequence.to_le_bytes());
        }
    }

    if kind.none {
        write_length(&mut hasher, 0);
    } else if kind.single {
        // "Do not lock-in the txout payee at other indices as txin".
        write_length(&mut hasher, input_index.saturating_add(1));
        for _ in 0..input_index {
            TxOut::default().serialize(&mut hasher);
        }
        transaction.outputs.get(input_index)?.serialize(&mut hasher);
    } else {
        write_length(&mut hasher, transaction.outputs.len());
        for output in &transaction.outputs {
            output.serialize(&mut hasher);
        }
    }
    hasher.put(&transaction.lock_time.to_le_bytes());
    hasher.put(&hash_type.to_le_bytes());
    Some(hasher.get_hash())
}

/// `GetPrevoutsSHA256` (`core:src/script/interpreter.cpp:1356-1365`).
fn prevouts_sha256(transaction: &Transaction) -> [u8; 32] {
    let mut hasher = HashWriter::new();
    for input in &transaction.inputs {
        input.prevout.serialize(&mut hasher);
    }
    hasher.get_sha256()
}

/// `GetSequencesSHA256` (`core:src/script/interpreter.cpp:1367-1376`).
fn sequences_sha256(transaction: &Transaction) -> [u8; 32] {
    let mut hasher = HashWriter::new();
    for input in &transaction.inputs {
        hasher.put(&input.sequence.to_le_bytes());
    }
    hasher.get_sha256()
}

/// `GetOutputsSHA256` (`core:src/script/interpreter.cpp:1378-1387`).
fn outputs_sha256(transaction: &Transaction) -> [u8; 32] {
    let mut hasher = HashWriter::new();
    for output in &transaction.outputs {
        output.serialize(&mut hasher);
    }
    hasher.get_sha256()
}

/// `GetSpentAmountsSHA256` (`core:src/script/interpreter.cpp:1389-1397`).
fn spent_amounts_sha256(spent: &[TxOut]) -> [u8; 32] {
    let mut hasher = HashWriter::new();
    for output in spent {
        hasher.put(&output.value.to_le_bytes());
    }
    hasher.get_sha256()
}

/// `GetSpentScriptsSHA256` (`core:src/script/interpreter.cpp:1399-1407`).
fn spent_scripts_sha256(spent: &[TxOut]) -> [u8; 32] {
    let mut hasher = HashWriter::new();
    for output in spent {
        write_bytes(&mut hasher, output.script_pub_key.as_bytes());
    }
    hasher.get_sha256()
}

/// The three hashes of BIP143 (`core:src/script/interpreter.h:175-179`).
#[derive(Clone)]
struct Bip143 {
    prevouts: [u8; 32],
    sequences: [u8; 32],
    outputs: [u8; 32],
}

/// The five hashes of BIP341 (`core:src/script/interpreter.h:166-174`).
#[derive(Clone)]
struct Bip341 {
    prevouts: [u8; 32],
    sequences: [u8; 32],
    outputs: [u8; 32],
    spent_amounts: [u8; 32],
    spent_scripts: [u8; 32],
}

/// What is the same for the inputs of a transaction: `PrecomputedTransactionData` (`core:src/script/interpreter.h:164-199`).
/// It belongs to the transaction it was made of; nothing checks that it is used with that one.
#[derive(Clone, Default)]
pub struct PrecomputedTransactionData {
    bip143: Option<Bip143>,
    bip341: Option<Bip341>,
    spent_outputs: Vec<TxOut>,
}

crate::secret::redacted_debug!(PrecomputedTransactionData => "PrecomputedTransactionData");

impl PrecomputedTransactionData {
    /// `Init` (`core:src/script/interpreter.cpp:1412-1462`). `spent_outputs` are the outputs the inputs spend, in order, or
    /// none when they are not known. Without `force`, what no input seems to need is left out; signing passes it, as the
    /// witnesses are not there yet.
    ///
    /// `None`, where Core asserts, when there are outputs and not one for each input.
    pub fn new(transaction: &Transaction, spent_outputs: Vec<TxOut>, force: bool) -> Option<Self> {
        let spent_ready = !spent_outputs.is_empty();
        if spent_ready && spent_outputs.len() != transaction.inputs.len() {
            return None;
        }
        let (mut uses_bip143, mut uses_bip341) = (force, force);
        for (index, input) in transaction.inputs.iter().enumerate() {
            if input.witness.is_empty() {
                continue;
            }
            // "Treat every witness-bearing spend with 34-byte scriptPubKey that starts with OP_1 as a Taproot spend", and
            // every other as a version 0 spend.
            match spent_outputs.get(index) {
                Some(output)
                    if output.script_pub_key.len() == 34
                        && output.script_pub_key.as_bytes().first() == Some(&OP_1) =>
                {
                    uses_bip341 = true;
                }
                _ => uses_bip143 = true,
            }
        }
        let mut own = Self::default();
        if uses_bip143 || uses_bip341 {
            let prevouts = prevouts_sha256(transaction);
            let sequences = sequences_sha256(transaction);
            let outputs = outputs_sha256(transaction);
            if uses_bip143 {
                own.bip143 = Some(Bip143 {
                    prevouts: sha256(&prevouts),
                    sequences: sha256(&sequences),
                    outputs: sha256(&outputs),
                });
            }
            if uses_bip341 && spent_ready {
                own.bip341 = Some(Bip341 {
                    prevouts,
                    sequences,
                    outputs,
                    spent_amounts: spent_amounts_sha256(&spent_outputs),
                    spent_scripts: spent_scripts_sha256(&spent_outputs),
                });
            }
        }
        own.spent_outputs = spent_outputs;
        Some(own)
    }

    /// `m_bip143_segwit_ready` (`core:src/script/interpreter.h:179`).
    pub fn is_bip143_ready(&self) -> bool {
        self.bip143.is_some()
    }

    /// `m_bip341_taproot_ready` (`core:src/script/interpreter.h:174`).
    pub fn is_bip341_ready(&self) -> bool {
        self.bip341.is_some()
    }
}

/// `SignatureHash` with `SigVersion::WITNESS_V0` (`core:src/script/interpreter.cpp:1609-1687`): the hash of BIP143.
/// `amount` is what the spent output holds. `None`, where Core asserts, when there is no such input.
pub fn witness_v0_signature_hash(
    script_code: &Script,
    transaction: &Transaction,
    input_index: usize,
    hash_type: i32,
    amount: i64,
    cache: Option<&PrecomputedTransactionData>,
) -> Option<[u8; 32]> {
    let own = transaction.inputs.get(input_index)?;
    let kind = EcdsaType::of(hash_type);
    let cache = cache.and_then(|cache| cache.bip143.as_ref());

    let mut hash_prevouts = [0; 32];
    let mut hash_sequence = [0; 32];
    let mut hash_outputs = [0; 32];
    if !kind.anyone_can_pay {
        hash_prevouts = cache.map_or_else(
            || sha256(&prevouts_sha256(transaction)),
            |cache| cache.prevouts,
        );
    }
    if !kind.anyone_can_pay && !kind.single && !kind.none {
        hash_sequence = cache.map_or_else(
            || sha256(&sequences_sha256(transaction)),
            |cache| cache.sequences,
        );
    }
    if !kind.single && !kind.none {
        hash_outputs = cache.map_or_else(
            || sha256(&outputs_sha256(transaction)),
            |cache| cache.outputs,
        );
    } else if kind.single
        && let Some(output) = transaction.outputs.get(input_index)
    {
        let mut inner = HashWriter::new();
        output.serialize(&mut inner);
        hash_outputs = inner.get_hash();
    }

    let mut hasher = HashWriter::new();
    hasher.put(&transaction.version.to_le_bytes());
    hasher.put(&hash_prevouts);
    hasher.put(&hash_sequence);
    own.prevout.serialize(&mut hasher);
    write_bytes(&mut hasher, script_code.as_bytes());
    hasher.put(&amount.to_le_bytes());
    hasher.put(&own.sequence.to_le_bytes());
    hasher.put(&hash_outputs);
    hasher.put(&transaction.lock_time.to_le_bytes());
    hasher.put(&hash_type.to_le_bytes());
    Some(hasher.get_hash())
}

/// What the message of BIP342 holds besides that of BIP341 (`core:src/script/interpreter.cpp:1569-1576`).
#[derive(Clone, Copy)]
pub struct Tapscript {
    /// The hash of the leaf that is run.
    pub tapleaf_hash: [u8; 32],
    /// The position of the last `OP_CODESEPARATOR` that was run, in opcodes, or 0xffffffff.
    pub code_separator_position: u32,
}

impl Tapscript {
    /// A leaf in which no `OP_CODESEPARATOR` has run.
    pub fn new(tapleaf_hash: [u8; 32]) -> Self {
        Self {
            tapleaf_hash,
            code_separator_position: u32::MAX,
        }
    }
}

crate::secret::redacted_debug!(Tapscript => "Tapscript");

/// The hash of an annex, its first byte included (`core:src/script/interpreter.cpp:1964`).
pub fn annex_hash(annex: &[u8]) -> [u8; 32] {
    let mut hasher = HashWriter::new();
    write_bytes(&mut hasher, annex);
    hasher.get_sha256()
}

/// `SignatureHashSchnorr` (`core:src/script/interpreter.cpp:1492-1580`): the hash of BIP341 for the key path, without
/// `tapscript`, and of BIP342 for a script, with it.
///
/// `None` where Core answers false: for a hash type that is not one, for `SINGLE` without an output of the input's index,
/// and when `cache` was made without the spent outputs. And, where Core asserts, when there is no such input.
pub fn schnorr_signature_hash(
    transaction: &Transaction,
    input_index: usize,
    hash_type: u8,
    cache: &PrecomputedTransactionData,
    annex_hash: Option<&[u8; 32]>,
    tapscript: Option<&Tapscript>,
) -> Option<[u8; 32]> {
    let own = transaction.inputs.get(input_index)?;
    let hashes = cache.bip341.as_ref()?;
    let spent = cache.spent_outputs.get(input_index)?;
    // "Default (no sighash byte) is equivalent to SIGHASH_ALL".
    let output_type = match hash_type {
        SIGHASH_DEFAULT => SIGHASH_ALL,
        _ => hash_type & SIGHASH_OUTPUT_MASK,
    };
    let anyone_can_pay = hash_type & SIGHASH_ANYONECANPAY != 0;
    if !matches!(hash_type, 0..=3 | 0x81..=0x83) {
        return None;
    }

    let mut hasher = HashWriter::tagged("TapSighash");
    // The epoch, 0.
    hasher.put(&[0]);
    hasher.put(&[hash_type]);
    hasher.put(&transaction.version.to_le_bytes());
    hasher.put(&transaction.lock_time.to_le_bytes());
    if !anyone_can_pay {
        hasher.put(&hashes.prevouts);
        hasher.put(&hashes.spent_amounts);
        hasher.put(&hashes.spent_scripts);
        hasher.put(&hashes.sequences);
    }
    if output_type == SIGHASH_ALL {
        hasher.put(&hashes.outputs);
    }

    let extension = if tapscript.is_some() { 2 } else { 0 };
    let spend_type: u8 = extension | u8::from(annex_hash.is_some());
    hasher.put(&[spend_type]);
    if anyone_can_pay {
        own.prevout.serialize(&mut hasher);
        spent.serialize(&mut hasher);
        hasher.put(&own.sequence.to_le_bytes());
    } else {
        hasher.put(&u32::try_from(input_index).ok()?.to_le_bytes());
    }
    if let Some(annex_hash) = annex_hash {
        hasher.put(annex_hash);
    }
    if output_type == SIGHASH_SINGLE {
        let mut inner = HashWriter::new();
        transaction.outputs.get(input_index)?.serialize(&mut inner);
        hasher.put(&inner.get_sha256());
    }
    if let Some(tapscript) = tapscript {
        hasher.put(&tapscript.tapleaf_hash);
        // The version of 32-byte public keys, 0.
        hasher.put(&[0]);
        hasher.put(&tapscript.code_separator_position.to_le_bytes());
    }
    Some(hasher.get_sha256())
}
