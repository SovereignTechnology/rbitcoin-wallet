//! Transactions and their serializations: `core:src/primitives/transaction.h` and the decoder of `core:src/core_io.cpp`.

use std::fmt;

use rbw_coreutil::{hex_str, try_parse_hex};

use crate::amount::money_range;
use crate::hash::HashWriter;
use crate::script::{MAX_SCRIPT_SIZE, Script};
use crate::serialize::{DeserializeError, Reader, Sink, SizeCounter, write_bytes, write_length};

/// `COutPoint::NULL_INDEX` (`core:src/primitives/transaction.h:35`).
pub const NULL_INDEX: u32 = u32::MAX;

/// `CTxIn::SEQUENCE_FINAL` (`core:src/primitives/transaction.h:77`).
pub const SEQUENCE_FINAL: u32 = 0xffff_ffff;

/// `CTxIn::MAX_SEQUENCE_NONFINAL` (`core:src/primitives/transaction.h:83`).
pub const MAX_SEQUENCE_NONFINAL: u32 = SEQUENCE_FINAL - 1;

/// `CTransaction::CURRENT_VERSION` (`core:src/primitives/transaction.h:290`).
pub const CURRENT_VERSION: u32 = 2;

/// The bytes that mean a transaction has witnesses: an empty input vector and the flag
/// (`core:src/primitives/transaction.h:255-260`).
const WITNESS_FLAG: u8 = 1;

macro_rules! identifier {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        ///
        /// `Display` is the hexadecimal text users see, with the bytes in reverse (`core:src/uint256.cpp:11-18`). `Debug`
        /// shows nothing: which transactions are whose is private.
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
        pub struct $name(pub [u8; 32]);

        impl $name {
            /// `FromHex` (`core:src/uint256.h:142-158`): 64 hexadecimal digits, in either case.
            pub fn from_hex(text: &str) -> Option<Self> {
                // An exact length, so there is no room for the spaces `try_parse_hex` skips.
                if text.len() != 64 || !text.bytes().all(|c| c.is_ascii_hexdigit()) {
                    return None;
                }
                let mut bytes: [u8; 32] = try_parse_hex(text)?.try_into().ok()?;
                bytes.reverse();
                Some(Self(bytes))
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let mut reversed = self.0;
                reversed.reverse();
                f.write_str(&hex_str(&reversed))
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(<redacted>)"))
            }
        }
    };
}

identifier! {
    /// The hash of a transaction without its witnesses: `Txid` (`core:src/primitives/transaction_identifier.h:60`).
    Txid
}

identifier! {
    /// The hash of a transaction with its witnesses: `Wtxid` (`core:src/primitives/transaction_identifier.h:62`).
    Wtxid
}

/// An output of another transaction: `COutPoint` (`core:src/primitives/transaction.h:29-56`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OutPoint {
    /// The transaction.
    pub txid: Txid,
    /// The index of the output.
    pub index: u32,
}

impl Default for OutPoint {
    /// `COutPoint()` (`core:src/primitives/transaction.h:37`): the null outpoint of a coinbase.
    fn default() -> Self {
        Self {
            txid: Txid::default(),
            index: NULL_INDEX,
        }
    }
}

impl OutPoint {
    /// `IsNull` (`core:src/primitives/transaction.h:43`).
    pub fn is_null(&self) -> bool {
        *self == Self::default()
    }

    /// The serialization (`core:src/primitives/transaction.h:40`).
    pub fn serialize(&self, sink: &mut impl Sink) {
        sink.put(&self.txid.0);
        sink.put(&self.index.to_le_bytes());
    }

    fn unserialize(reader: &mut Reader<'_>) -> Result<Self, DeserializeError> {
        Ok(Self {
            txid: Txid(reader.array()?),
            index: reader.u32()?,
        })
    }
}

/// An input: `CTxIn` (`core:src/primitives/transaction.h:62-135`).
///
/// Two inputs are equal here when their witnesses are too. Core's comparison leaves the witness out
/// (`core:src/primitives/transaction.h:127-132`): that is [`TxIn::equals_without_witness`].
#[derive(Clone, PartialEq, Eq)]
pub struct TxIn {
    /// What is spent.
    pub prevout: OutPoint,
    /// The script.
    pub script_sig: Script,
    /// The sequence number.
    pub sequence: u32,
    /// The witness stack: `CScriptWitness` (`core:src/script/script.h:577-593`).
    pub witness: Vec<Vec<u8>>,
}

impl Default for TxIn {
    /// `CTxIn()` (`core:src/primitives/transaction.h:117-120`).
    fn default() -> Self {
        Self {
            prevout: OutPoint::default(),
            script_sig: Script::new(),
            sequence: SEQUENCE_FINAL,
            witness: Vec::new(),
        }
    }
}

impl TxIn {
    /// `operator==` (`core:src/primitives/transaction.h:127-132`).
    pub fn equals_without_witness(&self, other: &Self) -> bool {
        self.prevout == other.prevout
            && self.script_sig == other.script_sig
            && self.sequence == other.sequence
    }

    /// The serialization, which the witness is not part of (`core:src/primitives/transaction.h:125`).
    pub fn serialize(&self, sink: &mut impl Sink) {
        self.prevout.serialize(sink);
        write_bytes(sink, self.script_sig.as_bytes());
        sink.put(&self.sequence.to_le_bytes());
    }

    fn unserialize(reader: &mut Reader<'_>) -> Result<Self, DeserializeError> {
        Ok(Self {
            prevout: OutPoint::unserialize(reader)?,
            script_sig: reader.bytes()?.into(),
            sequence: reader.u32()?,
            witness: Vec::new(),
        })
    }
}

/// An output: `CTxOut` (`core:src/primitives/transaction.h:140-173`).
#[derive(Clone, PartialEq, Eq)]
pub struct TxOut {
    /// The amount in satoshis; any number, as it is read.
    pub value: i64,
    /// The script.
    pub script_pub_key: Script,
}

impl Default for TxOut {
    /// `CTxOut()` (`core:src/primitives/transaction.h:146-149`): the null output, whose amount is -1.
    fn default() -> Self {
        Self {
            value: -1,
            script_pub_key: Script::new(),
        }
    }
}

impl TxOut {
    /// `IsNull` (`core:src/primitives/transaction.h:161-164`).
    pub fn is_null(&self) -> bool {
        self.value == -1
    }

    /// The serialization (`core:src/primitives/transaction.h:153`).
    pub fn serialize(&self, sink: &mut impl Sink) {
        sink.put(&self.value.to_le_bytes());
        write_bytes(sink, self.script_pub_key.as_bytes());
    }

    /// Reads what [`TxOut::serialize`] writes.
    pub fn unserialize(reader: &mut Reader<'_>) -> Result<Self, DeserializeError> {
        Ok(Self {
            value: reader.i64()?,
            script_pub_key: reader.bytes()?.into(),
        })
    }
}

/// The sum of a transaction's outputs, or one of them, is not a valid amount
/// (`core:src/primitives/transaction.cpp:102-103`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValueOutOfRange;

impl fmt::Display for ValueOutOfRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GetValueOut: value out of range")
    }
}

impl std::error::Error for ValueOutOfRange {}

/// A transaction: `CMutableTransaction` (`core:src/primitives/transaction.h:371-415`), with the functions of
/// `CTransaction` (`:286-368`). Nothing is cached: an identifier is computed each time it is asked for.
///
/// `Debug` shows how many inputs and outputs there are. Equality is of everything, the witnesses included.
#[derive(Clone, PartialEq, Eq)]
pub struct Transaction {
    /// The version.
    pub version: u32,
    /// The inputs.
    pub inputs: Vec<TxIn>,
    /// The outputs.
    pub outputs: Vec<TxOut>,
    /// The lock time.
    pub lock_time: u32,
}

crate::secret::redacted_debug! {
    OutPoint => "OutPoint",
    TxIn => "TxIn",
    TxOut => "TxOut",
}

impl fmt::Debug for Transaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Transaction")
            .field("inputs", &self.inputs.len())
            .field("outputs", &self.outputs.len())
            .finish_non_exhaustive()
    }
}

impl Default for Transaction {
    /// `CMutableTransaction()` (`core:src/primitives/transaction.cpp:66`).
    fn default() -> Self {
        Self {
            version: CURRENT_VERSION,
            inputs: Vec::new(),
            outputs: Vec::new(),
            lock_time: 0,
        }
    }
}

impl Transaction {
    /// `HasWitness` (`core:src/primitives/transaction.h:406-414`): whether any input has a witness.
    pub fn has_witness(&self) -> bool {
        self.inputs.iter().any(|input| !input.witness.is_empty())
    }

    /// `IsNull` (`core:src/primitives/transaction.h:330-332`).
    pub fn is_null(&self) -> bool {
        self.inputs.is_empty() && self.outputs.is_empty()
    }

    /// `IsCoinBase` (`core:src/primitives/transaction.h:347-350`).
    pub fn is_coin_base(&self) -> bool {
        matches!(self.inputs.as_slice(), [input] if input.prevout.is_null())
    }

    /// `SerializeTransaction` (`core:src/primitives/transaction.h:241-269`): with the witnesses if there are any and
    /// `allow_witness` is set. A transaction without inputs and witnesses is written in the plain form, which with
    /// `allow_witness` is read back as something else (`:204-222`).
    pub fn serialize(&self, sink: &mut impl Sink, allow_witness: bool) {
        let with_witness = allow_witness && self.has_witness();
        sink.put(&self.version.to_le_bytes());
        if with_witness {
            write_length(sink, 0);
            sink.put(&[WITNESS_FLAG]);
        }
        write_length(sink, self.inputs.len());
        for input in &self.inputs {
            input.serialize(sink);
        }
        write_length(sink, self.outputs.len());
        for output in &self.outputs {
            output.serialize(sink);
        }
        if with_witness {
            for input in &self.inputs {
                write_length(sink, input.witness.len());
                for element in &input.witness {
                    write_bytes(sink, element);
                }
            }
        }
        sink.put(&self.lock_time.to_le_bytes());
    }

    /// `TX_WITH_WITNESS` (`core:src/primitives/transaction.h:181`): the bytes with witnesses.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.total_size());
        self.serialize(&mut out, true);
        out
    }

    /// `TX_NO_WITNESS` (`core:src/primitives/transaction.h:182`): the bytes without witnesses.
    pub fn to_bytes_without_witness(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.serialize(&mut out, false);
        out
    }

    /// `UnserializeTransaction` (`core:src/primitives/transaction.h:201-239`). What follows the transaction is left in the
    /// reader.
    pub fn unserialize(
        reader: &mut Reader<'_>,
        allow_witness: bool,
    ) -> Result<Self, DeserializeError> {
        let version = reader.u32()?;
        let mut flags = 0;
        // "Try to read the vin. In case the dummy is there, this will be read as an empty vector."
        let mut inputs = reader.vector(TxIn::unserialize)?;
        let mut outputs = Vec::new();
        if inputs.is_empty() && allow_witness {
            // "We read a dummy or an empty vin."
            flags = reader.u8()?;
            if flags != 0 {
                inputs = reader.vector(TxIn::unserialize)?;
                outputs = reader.vector(TxOut::unserialize)?;
            }
        } else {
            // "We read a non-empty vin. Assume a normal vout follows."
            outputs = reader.vector(TxOut::unserialize)?;
        }
        if flags & WITNESS_FLAG != 0 {
            flags ^= WITNESS_FLAG;
            let mut has_witness = false;
            for input in &mut inputs {
                input.witness = reader.vector(Reader::bytes)?;
                has_witness |= !input.witness.is_empty();
            }
            if !has_witness {
                return Err(DeserializeError::SuperfluousWitness);
            }
        }
        if flags != 0 {
            return Err(DeserializeError::UnknownOptionalData);
        }
        Ok(Self {
            version,
            inputs,
            outputs,
            lock_time: reader.u32()?,
        })
    }

    fn hash(&self, allow_witness: bool) -> [u8; 32] {
        let mut writer = HashWriter::new();
        self.serialize(&mut writer, allow_witness);
        writer.get_hash()
    }

    /// `GetHash` (`core:src/primitives/transaction.cpp:69-72`).
    pub fn txid(&self) -> Txid {
        Txid(self.hash(/* allow_witness */ false))
    }

    /// `GetWitnessHash` (`core:src/primitives/transaction.cpp:86-93`): the [`Transaction::txid`] without witnesses.
    pub fn wtxid(&self) -> Wtxid {
        Wtxid(self.hash(/* allow_witness */ true))
    }

    /// `ComputeTotalSize` (`core:src/primitives/transaction.cpp:110-113`): the bytes with witnesses.
    pub fn total_size(&self) -> usize {
        let mut size = SizeCounter::default();
        self.serialize(&mut size, true);
        size.0
    }

    /// `GetValueOut` (`core:src/primitives/transaction.cpp:98-108`): the sum of the outputs.
    pub fn value_out(&self) -> Result<i64, ValueOutOfRange> {
        self.outputs.iter().try_fold(0i64, |sum, output| {
            sum.checked_add(output.value)
                .filter(|&sum| money_range(output.value) && money_range(sum))
                .ok_or(ValueOutOfRange)
        })
    }

    /// `Equals` (`core:src/primitives/transaction.h:352-363`): equality with or without the scripts and the witnesses of the
    /// inputs.
    pub fn equals(&self, other: &Self, script_sigs: bool, witnesses: bool) -> bool {
        self.lock_time == other.lock_time
            && self.version == other.version
            && self.outputs == other.outputs
            && self.inputs.len() == other.inputs.len()
            && self.inputs.iter().zip(&other.inputs).all(|(a, b)| {
                a.prevout == b.prevout
                    && a.sequence == b.sequence
                    && (!script_sigs || a.script_sig == b.script_sig)
                    && (!witnesses || a.witness == b.witness)
            })
    }

    /// `CheckTxScriptsSanity` (`core:src/core_io.cpp:134-152`): whether the scripts have only known opcodes and are not too
    /// long.
    fn scripts_are_sane(&self) -> bool {
        let sane = |script: &Script| script.has_valid_ops() && script.len() <= MAX_SCRIPT_SIZE;
        (self.is_coin_base() || self.inputs.iter().all(|input| sane(&input.script_sig)))
            && self
                .outputs
                .iter()
                .all(|output| sane(&output.script_pub_key))
    }
}

/// One way to read all of some bytes as a transaction (`core:src/core_io.cpp:174-182`, `:192-200`).
fn decode_whole(data: &[u8], allow_witness: bool) -> Option<Transaction> {
    let mut reader = Reader::new(data);
    let transaction = Transaction::unserialize(&mut reader, allow_witness).ok()?;
    reader.is_empty().then_some(transaction)
}

/// `DecodeTx` (`core:src/core_io.cpp:154-223`): a transaction that may be in the form with witnesses or without. When the
/// bytes can be read both ways, the one whose scripts make sense is taken, and the one with witnesses when both or
/// neither do.
pub fn decode_tx(data: &[u8], try_no_witness: bool, try_witness: bool) -> Option<Transaction> {
    let extended = if try_witness {
        decode_whole(data, /* allow_witness */ true)
    } else {
        None
    };
    if let Some(transaction) = &extended
        && transaction.scripts_are_sane()
    {
        return extended;
    }
    let legacy = if try_no_witness {
        decode_whole(data, /* allow_witness */ false)
    } else {
        None
    };
    if let Some(transaction) = &legacy
        && transaction.scripts_are_sane()
    {
        return legacy;
    }
    extended.or(legacy)
}

/// `DecodeHexTx` (`core:src/core_io.cpp:225-233`): [`decode_tx`] of hexadecimal text, without spaces and not empty
/// (`IsHex`).
pub fn decode_hex_tx(hex: &str, try_no_witness: bool, try_witness: bool) -> Option<Transaction> {
    if !rbw_coreutil::is_hex(hex) {
        return None;
    }
    decode_tx(&try_parse_hex(hex)?, try_no_witness, try_witness)
}

/// `EncodeHexTx` (`core:src/core_io.cpp:404-409`): the bytes with witnesses, as hexadecimal text.
pub fn encode_hex_tx(transaction: &Transaction) -> String {
    hex_str(&transaction.to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(bytes: &[u8], allow_witness: bool) -> Result<Transaction, DeserializeError> {
        Transaction::unserialize(&mut Reader::new(bytes), allow_witness)
    }

    fn sample() -> Transaction {
        let mut transaction = Transaction::default();
        for n in 0..3u8 {
            transaction.inputs.push(TxIn {
                prevout: OutPoint {
                    txid: Txid([n; 32]),
                    index: u32::from(n),
                },
                script_sig: Script::new().data(&[n; 5]),
                ..TxIn::default()
            });
            transaction.outputs.push(TxOut {
                value: i64::from(n),
                script_pub_key: Script::new().int(1),
            });
        }
        transaction
    }

    #[test]
    fn witness_forms() {
        let mut transaction = sample();
        let plain = transaction.to_bytes();
        assert_eq!(plain, transaction.to_bytes_without_witness());
        assert!(read(&plain, true).as_ref() == Ok(&transaction));
        assert!(read(&plain, false).as_ref() == Ok(&transaction));
        assert_eq!(transaction.txid().0, transaction.wtxid().0);

        transaction.inputs[1].witness = vec![vec![], vec![1, 2, 3]];
        let full = transaction.to_bytes();
        assert_eq!(transaction.total_size(), full.len());
        assert_eq!(transaction.to_bytes_without_witness(), plain);
        // Marker, flag, two empty stacks, one stack of two elements.
        assert_eq!(full.len(), plain.len() + 2 + 1 + 1 + (1 + 1 + 4));
        assert_eq!(&full[4..6], &[0, 1]);
        assert!(read(&full, true).as_ref() == Ok(&transaction));
        assert_ne!(transaction.txid().0, transaction.wtxid().0);
        let without = read(&plain, true).unwrap();
        assert!(without != transaction);
        assert!(without.equals(&transaction, true, false));
        assert!(!without.equals(&transaction, true, true));
        assert!(without.inputs[1].equals_without_witness(&transaction.inputs[1]));
    }

    #[test]
    fn witness_refusals() {
        let mut transaction = sample();
        transaction.inputs[0].witness = vec![vec![1]];
        let full = transaction.to_bytes();
        // Every flag but 1 is unknown; a flag without bit 0 is not followed by witnesses.
        for flag in 2..=255u8 {
            let mut bytes = full.clone();
            bytes[5] = flag;
            assert!(read(&bytes, true).is_err(), "{flag}");
            if flag & 1 != 0 {
                assert_eq!(
                    read(&bytes, true),
                    Err(DeserializeError::UnknownOptionalData)
                );
            }
        }
        // The witness flag with empty stacks only.
        let mut empty = full[..full.len() - 4 - 5].to_vec();
        empty.extend_from_slice(&[0, 0, 0]);
        empty.extend_from_slice(&[0; 4]);
        assert_eq!(
            read(&empty, true),
            Err(DeserializeError::SuperfluousWitness)
        );
        // The witness flag and no inputs.
        assert_eq!(
            read(&[2, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0], true),
            Err(DeserializeError::SuperfluousWitness)
        );
        // Flags without a transaction of that form behind them: an empty vin, then 2, then no vin and no vout.
        assert_eq!(
            read(&[2, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0], true),
            Err(DeserializeError::UnknownOptionalData)
        );
        for len in 0..full.len() {
            assert!(read(&full[..len], true).is_err(), "{len}");
        }
    }

    #[test]
    fn no_inputs() {
        let empty = Transaction::default();
        assert!(empty.is_null());
        let bytes = empty.to_bytes();
        assert_eq!(bytes, [2, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert!(read(&bytes, true).as_ref() == Ok(&empty));
        assert!(read(&bytes, false).as_ref() == Ok(&empty));
        // One output and no input: in the form with witnesses, the count of outputs is the witness flag.
        let mut one = Transaction::default();
        one.outputs.push(TxOut {
            value: 7,
            script_pub_key: Script::new(),
        });
        let bytes = one.to_bytes();
        assert!(read(&bytes, true).is_err());
        assert!(read(&bytes, false).as_ref() == Ok(&one));
        assert!(decode_tx(&bytes, true, true).as_ref() == Some(&one));
        assert!(decode_tx(&bytes, false, true).is_none());
        assert!(decode_tx(&bytes, true, false).as_ref() == Some(&one));
        assert!(decode_tx(&bytes, false, false).is_none());
    }

    #[test]
    fn values() {
        let mut transaction = Transaction::default();
        let mut add = |value| {
            transaction.outputs.push(TxOut {
                value,
                script_pub_key: Script::new(),
            });
            transaction.value_out()
        };
        assert_eq!(
            add(crate::amount::MAX_MONEY - 1),
            Ok(crate::amount::MAX_MONEY - 1)
        );
        assert_eq!(add(1), Ok(crate::amount::MAX_MONEY));
        assert_eq!(add(1), Err(ValueOutOfRange));
        assert_eq!(add(-2), Err(ValueOutOfRange));
        assert_eq!(
            ValueOutOfRange.to_string(),
            "GetValueOut: value out of range"
        );
        for value in [-1, crate::amount::MAX_MONEY + 1, i64::MAX, i64::MIN] {
            let mut transaction = Transaction::default();
            for value in [1, value] {
                transaction.outputs.push(TxOut {
                    value,
                    script_pub_key: Script::new(),
                });
            }
            assert_eq!(transaction.value_out(), Err(ValueOutOfRange));
        }
    }

    #[test]
    fn identifiers() {
        let text = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
        let txid = Txid::from_hex(text).unwrap();
        assert_eq!(txid.0[0], 0x1f);
        assert_eq!(txid.to_string(), text);
        assert_eq!(Txid::from_hex(&text.to_uppercase()), Some(txid));
        for bad in [
            "",
            &text[2..],
            &format!("{text}00"),
            &format!("0x{}", &text[2..]),
            &format!("{} 1", &text[..62]),
            &format!("{}g", &text[..63]),
        ] {
            assert_eq!(Txid::from_hex(bad), None);
        }
        assert_eq!(format!("{txid:?}"), "Txid(<redacted>)");
        assert_eq!(format!("{:?}", Wtxid(txid.0)), "Wtxid(<redacted>)");
        assert!(OutPoint::default().is_null());
        assert_eq!(
            format!("{:?}", sample()),
            "Transaction { inputs: 3, outputs: 3, .. }"
        );
    }

    #[test]
    fn coin_base() {
        let mut transaction = sample();
        assert!(!transaction.is_coin_base());
        transaction.inputs = vec![TxIn::default()];
        assert!(transaction.is_coin_base());
        transaction.inputs[0].prevout.index = 0;
        assert!(!transaction.is_coin_base());
    }
}
