//! Raw blocks, raw transactions and coins, as they are handed on.

use std::fmt;
use std::sync::Arc;

use crate::hash::{BlockHash, Txid, sha256d};
use crate::header::HEADER_SIZE;
use crate::tx::{
    BlockTransaction, block_is_consistent, block_transactions, block_txids, output_count, txid_of,
};

/// A block as it is serialized. Its first 80 bytes hash to its hash. Made by [`RawBlock::checked`], what follows them
/// is the block's transactions, as far as the block shows; made by [`RawBlock::unchecked`], nothing behind them was
/// looked at. A clone shares the bytes. `Debug` shows none of them.
#[derive(Clone, PartialEq, Eq)]
pub struct RawBlock {
    hash: BlockHash,
    bytes: Arc<Vec<u8>>,
}

impl RawBlock {
    /// `None` when `bytes` do not begin with the header of `hash`, are nothing but a header, or are not a block whose
    /// transactions are those of its header as far as Core checks a block without its chain (`spec/04` CS-027): they
    /// do not parse, there are none, the first is no coinbase or another is one, their merkle root is not the
    /// header's, the tree repeats transactions behind the root (CVE-2012-2459), or they have witnesses that the
    /// coinbase does not commit to.
    pub fn checked(bytes: Vec<u8>, hash: &BlockHash) -> Option<Self> {
        let header = bytes.get(..HEADER_SIZE)?;
        let is_block = bytes.len() > HEADER_SIZE && sha256d(&[header]) == *hash.as_bytes();
        if !is_block || !block_is_consistent(&bytes) {
            return None;
        }
        // The header commits to the txids, the tree repeats none of them, and the coinbase commits to the witnesses:
        // no other transactions and no other witnesses have this hash. Two exceptions are left, and the block's
        // validity in its chain is not looked at: a block from which every witness was taken, the coinbase's
        // reserved value too, as its height is not known here; and a block with a coinbase of 64 bytes, which Core
        // neglects as it takes 224 bits of work or more (`core:src/validation.cpp:4053-4055`).
        Some(Self {
            hash: *hash,
            bytes: Arc::new(bytes),
        })
    }

    /// As [`RawBlock::checked`], without looking at the transactions. Only for fixtures whose header is not the one
    /// the transactions make: tests that exercise blocks the chain would never carry.
    #[doc(hidden)]
    pub fn unchecked(bytes: Vec<u8>, hash: &BlockHash) -> Option<Self> {
        let header = bytes.get(..HEADER_SIZE)?;
        let is_block = bytes.len() > HEADER_SIZE && sha256d(&[header]) == *hash.as_bytes();
        is_block.then(|| Self {
            hash: *hash,
            bytes: Arc::new(bytes),
        })
    }

    /// The block's hash.
    pub fn hash(&self) -> &BlockHash {
        &self.hash
    }

    /// The whole block.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The hash of the parent as the header has it; all zeros in a genesis block. What CS-021 asks to be
    /// compared with the block processed before.
    pub fn prev(&self) -> BlockHash {
        // Never absent: the block has a header.
        let prev = self.bytes.get(4..36).and_then(|prev| prev.try_into().ok());
        BlockHash::from_bytes(prev.unwrap_or_default())
    }

    /// The time in its header.
    pub fn time(&self) -> u32 {
        let time = self.bytes.get(68..72).and_then(|time| time.try_into().ok());
        u32::from_le_bytes(time.unwrap_or_default())
    }

    /// The header.
    pub fn header(&self) -> &[u8] {
        self.bytes.get(..HEADER_SIZE).unwrap_or_default()
    }

    /// The ids of its transactions, in order; `None` when what stands behind the header is no list of them. They are
    /// not compared with the header's merkle root.
    pub fn txids(&self) -> Option<Vec<Txid>> {
        block_txids(&self.bytes)
    }

    /// Its transactions, in order, under the same condition.
    pub fn transactions(&self) -> Option<Vec<BlockTransaction<'_>>> {
        block_transactions(&self.bytes)
    }
}

impl fmt::Debug for RawBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawBlock")
            .field("len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

/// A transaction as it is serialized, with its witnesses. Its txid is that of the bytes. `Debug` shows
/// neither.
#[derive(Clone, PartialEq, Eq)]
pub struct RawTransaction {
    txid: Txid,
    bytes: Vec<u8>,
}

impl RawTransaction {
    /// `None` when `bytes` are not one transaction, or it is not the one with this id.
    pub fn checked(bytes: Vec<u8>, txid: &Txid) -> Option<Self> {
        (txid_of(&bytes)? == *txid).then_some(Self { txid: *txid, bytes })
    }

    /// The transaction's id.
    pub fn txid(&self) -> &Txid {
        &self.txid
    }

    /// The whole transaction.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// How many outputs it has.
    pub fn output_count(&self) -> u32 {
        // Never absent: the bytes are a transaction.
        output_count(&self.bytes).unwrap_or_default()
    }
}

impl fmt::Debug for RawTransaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawTransaction").finish_non_exhaustive()
    }
}

/// An unspent output, as `gettxout` describes it. `Debug` shows nothing of it.
#[derive(Clone, PartialEq, Eq)]
pub struct Coin {
    /// The value in satoshis.
    pub value: i64,
    /// The value as the node wrote it, byte for byte.
    pub value_text: String,
    /// The output script.
    pub script: Vec<u8>,
    /// Whether the transaction is a coinbase.
    pub coinbase: bool,
    /// Confirmations at [`Coin::best_block`]; 0 for an output of the mempool
    /// (`rbitcoin:crates/rbitcoin-rpc/src/methods/chain.rs:1611-1621`).
    pub confirmations: u32,
    /// The tip the node read the coin at.
    pub best_block: BlockHash,
}

impl fmt::Debug for Coin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Coin").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::RawBlock;
    use crate::hash::{BlockHash, Txid, sha256d};
    use crate::tx::{merkle_root, txid_of};
    use rbw_coreutil::try_parse_hex;
    use rbw_json::Value;

    /// The coinbase of block 0 of every chain (`core:src/kernel/chainparams.cpp:37-68`).
    const GENESIS_COINBASE: &str = concat!(
        "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff4d",
        "04ffff001d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e20",
        "6272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73ffffffff0100f2052a0100",
        "0000434104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4",
        "f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac00000000"
    );

    /// A block of the one transaction, its header committing to its root.
    fn single_tx_block() -> (Vec<u8>, BlockHash) {
        let coinbase = try_parse_hex(GENESIS_COINBASE).unwrap();
        let txid = txid_of(&coinbase).unwrap();
        let mut header = [0u8; 80];
        header[4..36].fill(0x22);
        header[36..68].copy_from_slice(&merkle_root(&[txid]));
        header[68..72].copy_from_slice(&[4, 3, 2, 1]);
        let hash = BlockHash::from_bytes(sha256d(&[&header]));
        let mut bytes = header.to_vec();
        bytes.push(1);
        bytes.extend_from_slice(&coinbase);
        (bytes, hash)
    }

    #[test]
    fn a_block_is_its_header_and_something() {
        let (bytes, hash) = single_tx_block();
        let block = RawBlock::checked(bytes.clone(), &hash).unwrap();
        assert_eq!(block.hash(), &hash);
        assert_eq!(block.bytes(), bytes.as_slice());
        assert_eq!(block.prev(), BlockHash::from_bytes([0x22; 32]));
        assert_eq!(block.time(), 0x0102_0304);
        // No header.
        assert!(RawBlock::checked(bytes[..79].to_vec(), &hash).is_none());
        // A header and nothing else.
        assert!(RawBlock::checked(bytes[..80].to_vec(), &hash).is_none());
        // A hash of another header.
        let other = BlockHash::from_bytes([0x33; 32]);
        assert!(RawBlock::checked(bytes.clone(), &other).is_none());
        // A block whose merkle root is not the transactions'.
        let mut wrong = bytes.clone();
        wrong[36] ^= 1;
        let wrong_hash = BlockHash::from_bytes(sha256d(&[&wrong[..80]]));
        assert!(RawBlock::checked(wrong, &wrong_hash).is_none());
        // One byte past the transactions.
        let mut longer = bytes.clone();
        longer.push(0);
        let longer_hash = BlockHash::from_bytes(sha256d(&[&longer[..80]]));
        assert_eq!(longer_hash, hash);
        assert!(RawBlock::checked(longer, &hash).is_none());
    }

    /// A transaction that spends output 0 of the transaction of `n`s and pays one satoshi to `OP_TRUE`; with
    /// `witness`, its input's witness is that one item.
    fn spend(n: u8, witness: Option<&[u8]>) -> Vec<u8> {
        let mut tx = vec![2, 0, 0, 0];
        if witness.is_some() {
            tx.extend([0, 1]);
        }
        tx.push(1);
        tx.extend([n; 32]);
        tx.extend([0; 4]);
        tx.push(0);
        tx.extend([0xff; 4]);
        tx.push(1);
        tx.extend(1u64.to_le_bytes());
        tx.extend([1, 0x51]);
        if let Some(item) = witness {
            tx.extend([1, u8::try_from(item.len()).unwrap()]);
            tx.extend(item);
        }
        tx.extend([0; 4]);
        tx
    }

    /// A coinbase that pays to each of `scripts`; its input's witness is the items of `witness`.
    fn coinbase(scripts: &[&[u8]], witness: &[&[u8]]) -> Vec<u8> {
        let mut tx = vec![2, 0, 0, 0];
        if !witness.is_empty() {
            tx.extend([0, 1]);
        }
        tx.push(1);
        tx.extend([0; 32]);
        tx.extend([0xff; 4]);
        tx.extend([2, 0x51, 0x51]);
        tx.extend([0xff; 4]);
        tx.push(u8::try_from(scripts.len()).unwrap());
        for script in scripts {
            tx.extend(5_000_000_000u64.to_le_bytes());
            tx.push(u8::try_from(script.len()).unwrap());
            tx.extend(*script);
        }
        if !witness.is_empty() {
            tx.push(u8::try_from(witness.len()).unwrap());
            for item in witness {
                tx.push(u8::try_from(item.len()).unwrap());
                tx.extend(*item);
            }
        }
        tx.extend([0; 4]);
        tx
    }

    /// The output script of BIP141's commitment to the witnesses of `others`, the transactions after the coinbase,
    /// with a reserved value of zeros, as Core's miner makes it (`core:src/validation.cpp:4005-4027`).
    fn commitment(others: &[&[u8]]) -> Vec<u8> {
        // The coinbase's leaf is all zeros; another's is its wtxid, the hash of all its bytes.
        let mut leaves = vec![Txid::from_bytes([0; 32])];
        leaves.extend(others.iter().map(|tx| Txid::from_bytes(sha256d(&[tx]))));
        let root = merkle_root(&leaves);
        [
            &[0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed][..],
            &sha256d(&[&root, &[0; 32]]),
        ]
        .concat()
    }

    fn txids(transactions: &[&[u8]]) -> Vec<Txid> {
        transactions.iter().map(|tx| txid_of(tx).unwrap()).collect()
    }

    /// A block of `transactions` whose header has `root` for its merkle root.
    fn block_with_root(root: [u8; 32], transactions: &[&[u8]]) -> (Vec<u8>, BlockHash) {
        let mut header = [0u8; 80];
        header[4..36].fill(0x22);
        header[36..68].copy_from_slice(&root);
        let hash = BlockHash::from_bytes(sha256d(&[&header]));
        let mut bytes = header.to_vec();
        bytes.push(u8::try_from(transactions.len()).unwrap());
        for tx in transactions {
            bytes.extend_from_slice(tx);
        }
        (bytes, hash)
    }

    /// Whether the block of `transactions`, its header committing to their txids, is taken.
    fn taken(transactions: &[&[u8]]) -> bool {
        let (bytes, hash) = block_with_root(merkle_root(&txids(transactions)), transactions);
        RawBlock::checked(bytes, &hash).is_some()
    }

    /// The block of testnet3 at `height` among Core's BIP158 vectors, and its hash.
    fn testnet_block(height: i64) -> (Vec<u8>, BlockHash) {
        let json = include_bytes!("../tests/data/core-32.1/test-data/blockfilters.json");
        let json = Value::read(json).unwrap();
        let row = json
            .values()
            .iter()
            .find(|row| row.values().first().and_then(|at| at.get_int().ok()) == Some(height))
            .unwrap();
        let text = |at: usize| row.values()[at].get_str().unwrap();
        let hash = BlockHash::from_hex(text(1)).unwrap();
        (try_parse_hex(text(2)).unwrap(), hash)
    }

    /// CVE-2012-2459 (`core:src/consensus/merkle.cpp:16-50`): with the last of three transactions again, the tree of
    /// four has the root of the three. Core refuses it as `bad-txns-duplicate` (`core:src/validation.cpp:3858-3866`).
    #[test]
    fn a_repeated_last_transaction_is_refused() {
        let (a, b, c) = (coinbase(&[&[0x51]], &[]), spend(1, None), spend(2, None));
        let three: [&[u8]; 3] = [&a, &b, &c];
        let four: [&[u8]; 4] = [&a, &b, &c, &c];
        let root = merkle_root(&txids(&three));
        assert_eq!(merkle_root(&txids(&four)), root);
        assert!(taken(&three));
        let (bytes, hash) = block_with_root(root, &four);
        assert!(RawBlock::checked(bytes, &hash).is_none());
    }

    /// The same a level up, as in Core's comment: six transactions and the last two again. The equal pair is above
    /// the leaves.
    #[test]
    fn a_repeated_pair_above_the_leaves_is_refused() {
        let first = coinbase(&[&[0x51]], &[]);
        let others: Vec<Vec<u8>> = (1..6).map(|n| spend(n, None)).collect();
        let six: Vec<&[u8]> = [&first]
            .into_iter()
            .chain(&others)
            .map(Vec::as_slice)
            .collect();
        let eight: Vec<&[u8]> = six.iter().chain(&six[4..]).copied().collect();
        let root = merkle_root(&txids(&six));
        assert_eq!(merkle_root(&txids(&eight)), root);
        assert!(taken(&six));
        let (bytes, hash) = block_with_root(root, &eight);
        assert!(RawBlock::checked(bytes, &hash).is_none());
    }

    /// The txids, and so the header, do not cover the witnesses; BIP141's commitment does. One byte of a witness
    /// changed is Core's `bad-witness-merkle-match` (`core:src/validation.cpp:3895-3906`).
    #[test]
    fn an_altered_witness_is_refused() {
        let paid = spend(1, Some(&[0xaa; 72]));
        let first = coinbase(&[&[0x51], &commitment(&[&paid])], &[&[0; 32]]);
        assert!(taken(&[&first, &paid]));
        // The last byte of the witness, before the lock time.
        let mut altered = paid.clone();
        let at = altered.len() - 5;
        altered[at] ^= 1;
        assert_eq!(txid_of(&altered), txid_of(&paid));
        assert!(!taken(&[&first, &altered]));
        // A block of testnet3 whose last transaction has a witness, changed in the same place.
        let (mut bytes, hash) = testnet_block(1_263_442);
        assert!(RawBlock::checked(bytes.clone(), &hash).is_some());
        let at = bytes.len() - 5;
        bytes[at] ^= 1;
        assert!(RawBlock::checked(bytes, &hash).is_none());
    }

    /// Witnesses and no commitment to them: Core's `unexpected-witness` (`core:src/validation.cpp:3913-3921`), with
    /// segwit active or not.
    #[test]
    fn witnesses_without_a_commitment_are_refused() {
        let paid = spend(1, Some(&[0xaa; 72]));
        assert!(!taken(&[&coinbase(&[&[0x51]], &[]), &paid]));
        // A reserved value is no commitment.
        assert!(!taken(&[&coinbase(&[&[0x51]], &[&[0; 32]]), &paid]));
        // Nor is a script one byte short of one.
        let mut short = commitment(&[&paid]);
        short.pop();
        assert!(!taken(&[&coinbase(&[&[0x51], &short], &[&[0; 32]]), &paid]));
    }

    /// With a commitment, the coinbase's witness is one reserved value of 32 bytes (`bad-witness-nonce-size`,
    /// `core:src/validation.cpp:3886-3893`), and the commitment is to that value.
    #[test]
    fn a_commitment_is_to_one_reserved_value() {
        let paid = spend(1, Some(&[0xaa; 72]));
        let to_paid = commitment(&[&paid]);
        let with = |witness: &[&[u8]]| taken(&[&coinbase(&[&[0x51], &to_paid], witness), &paid]);
        assert!(with(&[&[0; 32]]));
        assert!(!with(&[]));
        assert!(!with(&[&[0; 31]]));
        assert!(!with(&[&[0; 33]]));
        assert!(!with(&[&[0; 32], &[0; 32]]));
        assert!(!with(&[&[1; 32]]));
    }

    /// Of outputs that have a commitment's shape the last is the commitment (`GetWitnessCommitmentIndex`,
    /// `core:src/consensus/validation.h:153-172`); a longer script of that shape is one.
    #[test]
    fn the_last_commitment_is_the_one() {
        let paid = spend(1, Some(&[0xaa; 72]));
        let right = commitment(&[&paid]);
        let wrong = commitment(&[]);
        let with = |scripts: &[&[u8]]| taken(&[&coinbase(scripts, &[&[0; 32]]), &paid]);
        assert!(with(&[&wrong, &right]));
        assert!(!with(&[&right, &wrong]));
        let longer = [&right[..], &[0x51]].concat();
        assert!(with(&[&wrong, &longer]));
    }

    /// Core's `bad-blk-length` for a block of no transactions (`core:src/validation.cpp:3954-3956`). Their merkle root
    /// is all zeros, which a header can have.
    #[test]
    fn a_block_of_no_transactions_is_refused() {
        assert_eq!(merkle_root(&[]), [0; 32]);
        let (bytes, hash) = block_with_root([0; 32], &[]);
        assert!(RawBlock::checked(bytes, &hash).is_none());
    }

    /// Core's `bad-cb-missing` (`core:src/validation.cpp:3958-3960`).
    #[test]
    fn a_block_that_does_not_begin_with_its_coinbase_is_refused() {
        let first = coinbase(&[&[0x51]], &[]);
        let paid = spend(1, None);
        assert!(taken(&[&first, &paid]));
        assert!(!taken(&[&paid]));
        assert!(!taken(&[&paid, &first]));
    }

    /// Core's `bad-cb-multiple` (`core:src/validation.cpp:3961-3963`).
    #[test]
    fn a_second_coinbase_is_refused() {
        let first = coinbase(&[&[0x51]], &[]);
        let second = coinbase(&[&[0x52]], &[]);
        assert!(taken(&[&first]));
        assert!(!taken(&[&first, &second]));
    }

    /// What Core takes is taken: a block with witnesses and the commitment to them, one with neither, and one with a
    /// commitment and no witness anywhere, which a block before segwit can be ([`RawBlock::checked`]).
    #[test]
    fn blocks_with_and_without_witnesses_are_taken() {
        let paid = spend(1, Some(&[0xaa; 72]));
        let plain = spend(2, None);
        let first = coinbase(&[&[0x51], &commitment(&[&paid, &plain])], &[&[0; 32]]);
        assert!(taken(&[&first, &paid, &plain]));
        // The coinbase's reserved value alone is a witness.
        let first = coinbase(&[&[0x51], &commitment(&[&plain])], &[&[0; 32]]);
        assert!(taken(&[&first, &plain]));
        assert!(taken(&[&coinbase(&[&[0x51]], &[]), &plain]));
        let first = coinbase(&[&[0x51], &commitment(&[&plain])], &[]);
        assert!(taken(&[&first, &plain]));
        let (bytes, hash) = single_tx_block();
        assert!(RawBlock::checked(bytes, &hash).is_some());
        // Testnet3 before segwit, and two blocks after it with witnesses.
        for height in [180_480, 926_485, 1_263_442] {
            let (bytes, hash) = testnet_block(height);
            assert!(RawBlock::checked(bytes, &hash).is_some(), "{height}");
        }
    }
}
