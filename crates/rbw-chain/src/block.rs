//! Raw blocks, raw transactions and coins, as they are handed on.

use std::fmt;
use std::sync::Arc;

use crate::hash::{BlockHash, Txid, sha256d};
use crate::header::HEADER_SIZE;

/// A block as it is serialized. Its first 80 bytes hash to its hash; nothing behind them was looked at.
/// A clone shares the bytes. `Debug` shows none of them.
#[derive(Clone, PartialEq, Eq)]
pub struct RawBlock {
    hash: BlockHash,
    bytes: Arc<Vec<u8>>,
}

impl RawBlock {
    /// `None` when `bytes` do not begin with the header of `hash`, or are nothing but a header: a block
    /// has transactions.
    pub(crate) fn checked(bytes: Vec<u8>, hash: &BlockHash) -> Option<Self> {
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
    pub(crate) txid: Txid,
    pub(crate) bytes: Vec<u8>,
}

impl RawTransaction {
    /// The transaction's id.
    pub fn txid(&self) -> &Txid {
        &self.txid
    }

    /// The whole transaction.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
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

    #[test]
    fn a_block_is_its_header_and_something() {
        let mut bytes = vec![0x11; 80];
        bytes[4..36].fill(0x22);
        let hash = BlockHash::from_bytes(sha256d(&[&bytes]));
        assert!(RawBlock::checked(bytes.clone(), &hash).is_none());
        bytes.push(0);
        let block = RawBlock::checked(bytes.clone(), &hash).unwrap();
        assert_eq!(block.hash(), &hash);
        assert_eq!(block.bytes(), bytes);
        assert_eq!(block.prev(), BlockHash::from_bytes([0x22; 32]));
        bytes[79] ^= 1;
        assert!(RawBlock::checked(bytes, &hash).is_none());
        assert!(RawBlock::checked(vec![0; 79], &hash).is_none());
    }
}
