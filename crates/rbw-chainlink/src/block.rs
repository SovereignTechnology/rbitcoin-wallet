//! Raw blocks, raw transactions and coins, as they are handed on.

use std::fmt;
use std::sync::Arc;

use crate::hash::{BlockHash, Txid, sha256d};
use crate::header::HEADER_SIZE;
use crate::tx::{BlockTransaction, block_transactions, block_txids, output_count, txid_of};

/// A block as it is serialized. Its first 80 bytes hash to its hash; nothing behind them was looked at.
/// A clone shares the bytes. `Debug` shows none of them.
#[derive(Clone, PartialEq, Eq)]
pub struct RawBlock {
    hash: BlockHash,
    bytes: Arc<Vec<u8>>,
}

impl RawBlock {
    /// `None` when `bytes` do not begin with the header of `hash`, are nothing but a header, the
    /// transactions do not parse, or their merkle root is not the header's (`spec/04` CS-027).
    pub fn checked(bytes: Vec<u8>, hash: &BlockHash) -> Option<Self> {
        let header = bytes.get(..HEADER_SIZE)?;
        let is_block = bytes.len() > HEADER_SIZE && sha256d(&[header]) == *hash.as_bytes();
        if !is_block {
            return None;
        }
        let txids = crate::tx::block_txids(&bytes)?;
        if crate::tx::merkle_root(&txids) != header[36..68] {
            return None;
        }
        // The merkle root was consistent with the transactions, so they are exactly the transactions of the block.
        Some(Self {
            hash: *hash,
            bytes: Arc::new(bytes),
        })
    }

    /// As [`RawBlock::checked`], without the merkle check. Only for fixtures whose header is not the one the
    /// transactions make: tests that exercise blocks the chain would never carry.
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
    /// Confirmations at the tip the node read last; 0 for an output of the mempool. Read apart from
    /// [`Coin::best_block`], so the two can be of two tips
    /// (`rbitcoin:crates/rbitcoin-rpc/src/methods/chain.rs:1351-1365`).
    pub confirmations: u32,
    /// The tip the node read last.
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
    use crate::hash::{BlockHash, sha256d};
    use crate::tx::{merkle_root, txid_of};
    use rbw_coreutil::try_parse_hex;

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
}
