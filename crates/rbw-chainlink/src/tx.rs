//! The txid of a serialized transaction, what it spends and its outputs: where its witnesses are, so that the rest can
//! be hashed. No script is looked at.

use std::fmt;

use crate::hash::{OutPoint, Txid, sha256d};
use crate::header::HEADER_SIZE;

/// Core's `MAX_SIZE` (`core:src/serialize.h:35`).
const MAX_SIZE: u64 = 0x0200_0000;

/// A position in serialized bytes. Every read is checked; `None` ends the parse.
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(n)?;
        let taken = self.bytes.get(self.at..end)?;
        self.at = end;
        Some(taken)
    }

    fn little_endian(&mut self, n: usize) -> Option<u64> {
        let mut value = 0u64;
        for byte in self.take(n)?.iter().rev() {
            value = (value << 8) | u64::from(*byte);
        }
        Some(value)
    }

    /// Core's `ReadCompactSize` (`core:src/serialize.h:333-363`): the shortest form only, at most
    /// `MAX_SIZE`.
    fn compact_size(&mut self) -> Option<u64> {
        let (value, least) = match self.little_endian(1)? {
            253 => (self.little_endian(2)?, 253),
            254 => (self.little_endian(4)?, 0x1_0000),
            255 => (self.little_endian(8)?, 0x1_0000_0000),
            small => (small, 0),
        };
        (value >= least && value <= MAX_SIZE).then_some(value)
    }

    fn bytes(&mut self) -> Option<&'a [u8]> {
        let len = self.compact_size()?;
        self.take(usize::try_from(len).ok()?)
    }

    /// The inputs, after their count: outpoint, script, sequence.
    fn inputs(&mut self, count: u64, seen: &mut impl Seen<'a>) -> Option<()> {
        for _ in 0..count {
            seen.input(self.take(36)?);
            self.bytes()?;
            self.take(4)?;
        }
        Some(())
    }

    /// The outputs with their count: value, script.
    fn outputs(&mut self, seen: &mut impl Seen<'a>) -> Option<u64> {
        let count = self.compact_size()?;
        for _ in 0..count {
            let value = self.little_endian(8)?;
            let script = self.bytes()?;
            seen.output(value, script);
        }
        Some(count)
    }
}

/// What a walk over a transaction comes past. Nothing of it is good before the walk has ended.
trait Seen<'a> {
    /// An input's outpoint: the txid and the index.
    fn input(&mut self, _outpoint: &'a [u8]) {}
    /// An output.
    fn output(&mut self, _value: u64, _script: &'a [u8]) {}
}

/// For a walk that is about the txid.
impl Seen<'_> for () {}

/// An output of a transaction in a block. `Debug` shows nothing of it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Output<'a> {
    /// The value in satoshis.
    pub value: i64,
    /// The output script.
    pub script: &'a [u8],
}

impl fmt::Debug for Output<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Output").finish_non_exhaustive()
    }
}

/// A transaction in a block, as far as the coins are concerned. `Debug` shows nothing of it.
#[derive(Clone, PartialEq, Eq)]
pub struct BlockTransaction<'a> {
    /// Its id.
    pub txid: Txid,
    /// The outputs it spends, in the order of its inputs. A coinbase has one, which is none
    /// ([`BlockTransaction::is_coinbase`]).
    pub spends: Vec<OutPoint>,
    /// Its outputs.
    pub outputs: Vec<Output<'a>>,
}

impl BlockTransaction<'_> {
    /// `IsCoinBase` (`core:src/primitives/transaction.h:347-350`).
    pub fn is_coinbase(&self) -> bool {
        matches!(self.spends.as_slice(), [one] if one.vout == u32::MAX && *one.txid.as_bytes() == [0; 32])
    }
}

impl fmt::Debug for BlockTransaction<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlockTransaction").finish_non_exhaustive()
    }
}

/// The inputs and outputs of a walk.
#[derive(Default)]
struct Coins<'a> {
    spends: Vec<OutPoint>,
    outputs: Vec<Output<'a>>,
}

impl<'a> Seen<'a> for Coins<'a> {
    fn input(&mut self, outpoint: &'a [u8]) {
        let split = outpoint.split_first_chunk::<32>();
        // Always so: an outpoint has 36 bytes.
        if let Some((txid, vout)) = split.and_then(|(txid, n)| Some((txid, n.try_into().ok()?))) {
            self.spends.push(OutPoint {
                txid: Txid::from_bytes(*txid),
                vout: u32::from_le_bytes(vout),
            });
        }
    }

    fn output(&mut self, value: u64, script: &'a [u8]) {
        self.outputs.push(Output {
            value: value.cast_signed(),
            script,
        });
    }
}

/// One transaction as it was walked over.
struct Walked {
    txid: Txid,
    outputs: u64,
}

impl<'a> Reader<'a> {
    /// The next transaction: the rules of `UnserializeTransaction` (`core:src/primitives/transaction.h:202-239`)
    /// with witnesses allowed.
    fn transaction(&mut self, seen: &mut impl Seen<'a>) -> Option<Walked> {
        let version = self.take(4)?;
        let mut body_start = self.at;
        let mut inputs = self.compact_size()?;
        let mut outputs = 0;
        let mut witness = false;
        if inputs == 0 {
            // A dummy for the extended format, or an empty list of inputs.
            let flags = self.little_endian(1)?;
            if flags != 0 {
                // Bit 0 says witnesses follow, any other is unknown.
                if flags != 1 {
                    return None;
                }
                witness = true;
                body_start = self.at;
                inputs = self.compact_size()?;
                self.inputs(inputs, seen)?;
                outputs = self.outputs(seen)?;
            }
            // With flags of zero Core reads nothing more: that byte is the empty list of outputs.
        } else {
            self.inputs(inputs, seen)?;
            outputs = self.outputs(seen)?;
        }
        let body = self.bytes.get(body_start..self.at)?;
        if witness {
            let mut any = false;
            for _ in 0..inputs {
                for _ in 0..self.compact_size()? {
                    self.bytes()?;
                    any = true;
                }
            }
            if !any {
                // "Superfluous witness record".
                return None;
            }
        }
        let lock_time = self.take(4)?;
        Some(Walked {
            txid: Txid::from_bytes(sha256d(&[version, body, lock_time])),
            outputs,
        })
    }
}

fn one_transaction(raw: &[u8]) -> Option<Walked> {
    let mut reader = Reader { bytes: raw, at: 0 };
    let walked = reader.transaction(&mut ())?;
    (reader.at == raw.len()).then_some(walked)
}

/// The txid of `raw`, or `None` when it is not one transaction in Core's serialization, with nothing behind it.
pub fn txid_of(raw: &[u8]) -> Option<Txid> {
    one_transaction(raw).map(|walked| walked.txid)
}

/// How many outputs the transaction `raw` has; `None` when it is none.
pub(crate) fn output_count(raw: &[u8]) -> Option<u32> {
    one_transaction(raw).and_then(|walked| u32::try_from(walked.outputs).ok())
}

/// The merkle root of the block for `txids`, in the order they appear in the block.
pub fn merkle_root(txids: &[Txid]) -> [u8; 32] {
    let mut level: Vec<[u8; 32]> = txids.iter().map(|txid| *txid.as_bytes()).collect();
    if level.is_empty() {
        return [0; 32];
    }
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            let last = *level.last().unwrap_or(&[0; 32]);
            level.push(last);
        }
        let mut next = Vec::with_capacity(level.len() / 2);
        let chunks = level.as_chunks::<2>();
        for pair in chunks.0 {
            next.push(sha256d(&[&pair[0], &pair[1]]));
        }
        level = next;
    }
    level[0]
}

/// The txids of the block `raw`, in its order; `None` when it is none.
pub(crate) fn block_txids(raw: &[u8]) -> Option<Vec<Txid>> {
    let mut reader = Reader { bytes: raw, at: 0 };
    reader.take(HEADER_SIZE)?;
    let mut txids = Vec::new();
    for _ in 0..reader.compact_size()? {
        txids.push(reader.transaction(&mut ())?.txid);
    }
    (reader.at == raw.len()).then_some(txids)
}

/// The transactions of the block `raw`, in its order; `None` when it is none.
pub(crate) fn block_transactions(raw: &[u8]) -> Option<Vec<BlockTransaction<'_>>> {
    let mut reader = Reader { bytes: raw, at: 0 };
    reader.take(HEADER_SIZE)?;
    let mut transactions = Vec::new();
    for _ in 0..reader.compact_size()? {
        let mut coins = Coins::default();
        let txid = reader.transaction(&mut coins)?.txid;
        transactions.push(BlockTransaction {
            txid,
            spends: coins.spends,
            outputs: coins.outputs,
        });
    }
    (reader.at == raw.len()).then_some(transactions)
}

#[cfg(test)]
mod tests {
    use super::{
        BlockTransaction, OutPoint, Txid, block_transactions, block_txids, output_count, txid_of,
    };
    use rbw_coreutil::try_parse_hex;

    fn id(hex: &str) -> Option<String> {
        txid_of(&try_parse_hex(hex).unwrap()).map(Txid::to_hex)
    }

    /// The coinbase of block 0 of every chain (`core:src/kernel/chainparams.cpp:37-68`), and its txid.
    const GENESIS_COINBASE: &str = concat!(
        "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff4d",
        "04ffff001d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e20",
        "6272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73ffffffff0100f2052a0100",
        "0000434104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4",
        "f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac00000000"
    );
    const GENESIS_TXID: &str = "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b";

    /// Two transactions with witnesses of Core's published test data (`core:src/test/data/tx_valid.json`),
    /// one and two inputs, the second with an empty stack for one of them. The txids were computed with a
    /// separate program.
    const WITH_WITNESS: [(&str, &str); 2] = [
        (
            concat!(
                "010000000001010001000000000000000000000000000000000000000000000000000000000000000000",
                "0000ffffffff01e8030000000000001976a9144c9c3dfac4207d5d8cb89df5722cb3d712385e3f88ac02",
                "483045022100cfb07164b36ba64c1b1e8c7720a56ad64d96f6ef332d3d37f9cb3c96477dc44502200a46",
                "4cd7a9cf94cd70f66ce4f4f0625ef650052c7afcfe29d7d7e01830ff91ed012103596d3451025c19dbbd",
                "eb932d6bf8bfb4ad499b95b6f88db8899efac102e5fc7100000000"
            ),
            "b2ce556154e5ab22bec0a2f990b2b843f4f4085486c0d2cd82873685c0012004",
        ),
        (
            concat!(
                "010000000001020001000000000000000000000000000000000000000000000000000000000000000000",
                "0000ffffffff00010000000000000000000000000000000000000000000000000000000000000100000000",
                "ffffffff01d00700000000000001510003483045022100e078de4e96a0e05dcdc0a414124dd8475782b5",
                "f3f0ed3f607919e9a5eeeb22bf02201de309b3a3109adb3de8074b3610d4cf454c49b61247a2779a0bcb",
                "f31c889333032103596d3451025c19dbbdeb932d6bf8bfb4ad499b95b6f88db8899efac102e5fc711976",
                "a9144c9c3dfac4207d5d8cb89df5722cb3d712385e3f88ac00000000"
            ),
            "60ebb1dd0b598e20dd0dd462ef6723dd49f8f803b6a2492926012360119cfdd7",
        ),
    ];

    #[test]
    fn published_transactions() {
        assert_eq!(id(GENESIS_COINBASE).as_deref(), Some(GENESIS_TXID));
        for (raw, txid) in WITH_WITNESS {
            assert_eq!(id(raw).as_deref(), Some(txid));
        }
    }

    /// The shortest one with a witness: one input, one output, one stack item. The txid is of the same
    /// transaction without marker, flag and witness.
    #[test]
    fn witnesses_are_not_part_of_the_txid() {
        let outpoint = "11".repeat(36);
        let core = format!("01{outpoint}00ffffffff0101000000000000000151");
        let plain = format!("02000000{core}07000000");
        let with = format!("020000000001{core}0102aabb07000000");
        let empty_item = format!("020000000001{core}010007000000");
        let txid = id(&plain).unwrap();
        assert_eq!(id(&with).as_deref(), Some(txid.as_str()));
        // An empty item is an item.
        assert_eq!(id(&empty_item).as_deref(), Some(txid.as_str()));
        for bad in [
            // Every stack empty.
            format!("020000000001{core}0007000000"),
            // Unknown flags.
            format!("020000000002{core}07000000"),
            format!("020000000003{core}0102aabb07000000"),
            // Something behind it.
            format!("{plain}00"),
            // Cut short, anywhere.
            plain[..plain.len() - 2].to_owned(),
            with[..with.len() - 2].to_owned(),
            plain[..20].to_owned(),
            String::new(),
            // A count that is not in its shortest form, and one past the limit.
            format!("02000000fd0100{}07000000", &core[2..]),
            format!("02000000fe01000003{}07000000", &core[2..]),
        ] {
            assert_eq!(id(&bad), None, "{bad}");
        }
        // Every proper prefix fails.
        let raw = try_parse_hex(&with).unwrap();
        for end in 0..raw.len() {
            assert!(txid_of(&raw[..end]).is_none(), "{end}");
        }
    }

    /// Core reads `00 00` as no inputs and no outputs.
    #[test]
    fn a_transaction_with_nothing_in_it() {
        assert!(id("02000000000007000000").is_some());
        assert_eq!(id("0200000000000700000000"), None);
    }

    #[test]
    fn a_script_longer_than_one_length_byte() {
        let outpoint = "11".repeat(36);
        let script = "51".repeat(300);
        // One input, no output, lock time.
        assert!(
            id(&format!(
                "0200000001{outpoint}fd2c01{script}ffffffff0007000000"
            ))
            .is_some()
        );
        assert_eq!(
            id(&format!(
                "0200000001{outpoint}fd2d01{script}ffffffff0007000000"
            )),
            None
        );
    }

    #[test]
    fn outputs_are_counted() {
        let count = |hex: &str| output_count(&try_parse_hex(hex).unwrap());
        assert_eq!(count(GENESIS_COINBASE), Some(1));
        for (raw, _) in WITH_WITNESS {
            assert_eq!(count(raw), Some(1));
        }
        let outpoint = "11".repeat(36);
        let output = "010000000000000000";
        assert_eq!(
            count(&format!(
                "0200000001{outpoint}00ffffffff03{output}{output}{output}00000000"
            )),
            Some(3)
        );
        // Neither inputs nor outputs, as Core reads it.
        assert_eq!(count("02000000000000000000"), Some(0));
        assert_eq!(count("0200000000000000000000"), None);
    }

    #[test]
    fn a_block_is_a_header_and_its_transactions() {
        let header = "00".repeat(80);
        let txids = |hex: &str| {
            block_txids(&try_parse_hex(hex).unwrap())
                .map(|txids| txids.into_iter().map(Txid::to_hex).collect::<Vec<_>>())
        };
        let (witness, witness_txid) = WITH_WITNESS[1];
        assert_eq!(
            txids(&format!("{header}02{GENESIS_COINBASE}{witness}")),
            Some(vec![GENESIS_TXID.to_owned(), witness_txid.to_owned()])
        );
        assert_eq!(txids(&format!("{header}00")), Some(Vec::new()));
        for bad in [
            String::new(),
            header.clone(),
            header[2..].to_owned(),
            format!("{header}01"),
            format!("{header}02{GENESIS_COINBASE}"),
            format!("{header}01{GENESIS_COINBASE}00"),
            // A count that is not in the shortest form.
            format!("{header}fd0100{GENESIS_COINBASE}"),
            // One that nothing stands behind.
            format!("{header}fe00000002{GENESIS_COINBASE}"),
        ] {
            assert_eq!(txids(&bad), None, "{bad}");
        }
    }

    /// A block of the coinbase of block 0 and of the published transactions, with what they spend and pay.
    #[test]
    fn the_transactions_of_a_block() {
        let mut raw = vec![0x11; 80];
        raw.push(3);
        for transaction in [GENESIS_COINBASE, WITH_WITNESS[0].0, WITH_WITNESS[1].0] {
            raw.extend(try_parse_hex(transaction).unwrap());
        }
        let transactions = block_transactions(&raw).unwrap();
        let ids: Vec<String> = transactions.iter().map(|one| one.txid.to_hex()).collect();
        assert_eq!(ids, [GENESIS_TXID, WITH_WITNESS[0].1, WITH_WITNESS[1].1]);
        let txids: Vec<Txid> = transactions.iter().map(|one| one.txid).collect();
        assert_eq!(block_txids(&raw), Some(txids));
        let spends = |index: usize| -> Vec<(u8, u32)> {
            let spends = transactions[index].spends.iter();
            spends
                .map(|one| (one.txid.as_bytes()[1], one.vout))
                .collect()
        };
        assert_eq!(spends(0), [(0, u32::MAX)]);
        assert_eq!(spends(1), [(1, 0)]);
        assert_eq!(spends(2), [(1, 0), (1, 1)]);
        let coinbase: Vec<bool> = transactions.iter().map(|one| one.is_coinbase()).collect();
        assert_eq!(coinbase, [true, false, false]);
        let outputs = |index: usize| -> Vec<(i64, usize)> {
            let outputs = transactions[index].outputs.iter();
            outputs.map(|one| (one.value, one.script.len())).collect()
        };
        assert_eq!(outputs(0), [(5_000_000_000, 67)]);
        assert_eq!(outputs(1), [(1000, 25)]);
        assert_eq!(outputs(2), [(2000, 1)]);
        for end in 0..raw.len() {
            assert!(block_transactions(&raw[..end]).is_none(), "{end}");
        }
        raw.push(0);
        assert!(block_transactions(&raw).is_none());
    }

    /// `IsCoinBase`: one input, and that of no output.
    #[test]
    fn what_a_coinbase_is() {
        let with = |spends: &[([u8; 32], u32)]| {
            let spends = spends.iter().map(|(txid, vout)| OutPoint {
                txid: Txid::from_bytes(*txid),
                vout: *vout,
            });
            BlockTransaction {
                txid: Txid::from_bytes([9; 32]),
                spends: spends.collect(),
                outputs: Vec::new(),
            }
            .is_coinbase()
        };
        let nothing = ([0; 32], u32::MAX);
        assert!(with(&[nothing]));
        assert!(!with(&[]));
        assert!(!with(&[nothing, nothing]));
        assert!(!with(&[([0; 32], 0)]));
        assert!(!with(&[([1; 32], u32::MAX)]));
    }
}
