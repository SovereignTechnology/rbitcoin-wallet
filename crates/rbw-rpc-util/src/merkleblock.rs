//! Core's `CMerkleBlock` and `CPartialMerkleTree` (`core:src/merkleblock.h`, `core:src/merkleblock.cpp`): a block's
//! header, and the part of its merkle tree that shows that some transactions are in it.

use rbw_keys::Txid;
use rbw_keys::hash::hash256;

/// The size of a block's header.
const HEADER_SIZE: usize = 80;

/// `MAX_BLOCK_WEIGHT / MIN_TRANSACTION_WEIGHT` (`core:src/consensus/consensus.h:15`, `:23`).
const MAX_TRANSACTIONS: u32 = 4_000_000 / (4 * 60);

/// Core's `MAX_SIZE` (`core:src/serialize.h:35`).
const MAX_SIZE: u64 = 0x0200_0000;

type Hash = [u8; 32];

fn hash_of_two(left: &Hash, right: &Hash) -> Hash {
    let mut both = [0; 64];
    let (start, end) = both.split_at_mut(32);
    start.copy_from_slice(left);
    end.copy_from_slice(right);
    hash256(&both)
}

/// Why bytes are no merkle block: what Core's streams throw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamError {
    /// `core:src/streams.h:112`.
    EndOfData,
    /// `core:src/serialize.h:345`, `:351`, `:357`.
    NonCanonicalSize,
    /// `core:src/serialize.h:360`.
    SizeTooLarge,
}

impl StreamError {
    /// `what()` of the `std::ios_base::failure`, to which the library adds the name of its error code.
    pub fn text(self) -> &'static str {
        match self {
            Self::EndOfData => "SpanReader::read(): end of data: iostream error",
            Self::NonCanonicalSize => "non-canonical ReadCompactSize(): iostream error",
            Self::SizeTooLarge => "ReadCompactSize(): size too large: iostream error",
        }
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], StreamError> {
        let (head, rest) = self.0.split_at_checked(len).ok_or(StreamError::EndOfData)?;
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], StreamError> {
        self.take(N)?.try_into().map_err(|_| StreamError::EndOfData)
    }

    /// `ReadCompactSize` (`core:src/serialize.h:333-363`).
    fn compact_size(&mut self) -> Result<usize, StreamError> {
        let [first] = self.array()?;
        let (size, least) = match first {
            253 => (u64::from(u16::from_le_bytes(self.array()?)), 253),
            254 => (u64::from(u32::from_le_bytes(self.array()?)), 0x1_0000),
            255 => (u64::from_le_bytes(self.array()?), 0x1_0000_0000),
            small => (u64::from(small), 0),
        };
        if size < least {
            return Err(StreamError::NonCanonicalSize);
        }
        usize::try_from(size)
            .ok()
            .filter(|_| size <= MAX_SIZE)
            .ok_or(StreamError::SizeTooLarge)
    }
}

fn put_compact_size(out: &mut Vec<u8>, size: usize) {
    if let Ok(small @ 0..=252) = u8::try_from(size) {
        out.push(small);
    } else if let Ok(size) = u16::try_from(size) {
        out.push(253);
        out.extend_from_slice(&size.to_le_bytes());
    } else {
        // Never more: a tree has at most `MAX_TRANSACTIONS` hashes, and what is read is below `MAX_SIZE`.
        out.push(254);
        out.extend_from_slice(&u32::try_from(size).unwrap_or(u32::MAX).to_le_bytes());
    }
}

/// `CPartialMerkleTree`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartialMerkleTree {
    transactions: u32,
    /// Whether a node is the parent of a txid that was asked for, or is one.
    bits: Vec<bool>,
    /// Txids and hashes of inner nodes.
    hashes: Vec<Hash>,
}

/// `CalcTreeWidth`: how many nodes there are at a height, for a number of transactions that is in a block.
fn width(transactions: u32, height: u32) -> u32 {
    transactions.div_ceil(1 << height)
}

/// The height of the root.
fn height(transactions: u32) -> u32 {
    let mut height = 0;
    while width(transactions, height) > 1 {
        height += 1;
    }
    height
}

impl PartialMerkleTree {
    /// The tree of a block's transactions, each with whether it is asked for. `None` for a block without one, which
    /// Core does not survive (`core:src/merkleblock.cpp:61`), and for one that has more than any block can.
    fn new(leaves: &[(Txid, bool)]) -> Option<Self> {
        let transactions = u32::try_from(leaves.len())
            .ok()
            .filter(|count| (1..=MAX_TRANSACTIONS).contains(count))?;
        // Every level, from the leaves up, so that no node is hashed twice.
        let mut level: Vec<(Hash, bool)> = leaves
            .iter()
            .map(|(txid, asked)| (txid.0, *asked))
            .collect();
        let mut levels = Vec::new();
        while level.len() > 1 {
            let above = level
                .chunks(2)
                .map(|pair| match pair {
                    [(left, a), (right, b)] => (hash_of_two(left, right), a | b),
                    [(only, asked), ..] => (hash_of_two(only, only), *asked),
                    [] => ([0; 32], false),
                })
                .collect();
            levels.push(std::mem::replace(&mut level, above));
        }
        levels.push(level);
        let mut tree = Self {
            transactions,
            bits: Vec::new(),
            hashes: Vec::new(),
        };
        tree.build(&levels, levels.len().saturating_sub(1), 0);
        Some(tree)
    }

    /// `TraverseAndBuild`. A position that does not exist is not a node.
    fn build(&mut self, levels: &[Vec<(Hash, bool)>], height: usize, position: usize) {
        let Some((hash, parent_of_match)) = levels.get(height).and_then(|l| l.get(position)) else {
            return;
        };
        self.bits.push(*parent_of_match);
        match height.checked_sub(1) {
            Some(below) if *parent_of_match => {
                self.build(levels, below, position * 2);
                self.build(levels, below, position * 2 + 1);
            }
            _ => self.hashes.push(*hash),
        }
    }

    fn serialize(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.transactions.to_le_bytes());
        put_compact_size(out, self.hashes.len());
        for hash in &self.hashes {
            out.extend_from_slice(hash);
        }
        // `BitsToBytes`.
        put_compact_size(out, self.bits.len().div_ceil(8));
        for bits in self.bits.chunks(8) {
            let byte = bits
                .iter()
                .rev()
                .fold(0u8, |byte, bit| (byte << 1) | u8::from(*bit));
            out.push(byte);
        }
    }

    fn unserialize(reader: &mut Reader<'_>) -> Result<Self, StreamError> {
        let transactions = u32::from_le_bytes(reader.array()?);
        let mut hashes = Vec::new();
        for _ in 0..reader.compact_size()? {
            hashes.push(reader.array()?);
        }
        let len = reader.compact_size()?;
        // `BytesToBits`.
        let bits = reader
            .take(len)?
            .iter()
            .flat_map(|byte| (0..8).map(move |bit| byte & (1 << bit) != 0))
            .collect();
        Ok(Self {
            transactions,
            bits,
            hashes,
        })
    }

    /// `ExtractMatches`: the merkle root, or the hash of all zeros when the tree is not one, and the txids that were
    /// asked for with their places in the block, as many as were found until then.
    pub fn extract_matches(&self) -> ([u8; 32], Vec<(u32, Txid)>) {
        let none = ([0; 32], Vec::new());
        let transactions = self.transactions;
        if transactions == 0
            || transactions > MAX_TRANSACTIONS
            || self.hashes.len() > usize::try_from(transactions).unwrap_or(usize::MAX)
            || self.bits.len() < self.hashes.len()
        {
            return none;
        }
        let mut walk = Walk {
            tree: self,
            bits_used: 0,
            hashes_used: 0,
            bad: false,
            matches: Vec::new(),
        };
        let root = walk.extract(height(transactions), 0);
        let good = !walk.bad
            // All but the padding.
            && walk.bits_used.div_ceil(8) == self.bits.len().div_ceil(8)
            && walk.hashes_used == self.hashes.len();
        (if good { root } else { [0; 32] }, walk.matches)
    }

    /// How many transactions the tree says the block has.
    pub fn transactions(&self) -> u32 {
        self.transactions
    }
}

/// `TraverseAndExtract` and what it counts.
struct Walk<'a> {
    tree: &'a PartialMerkleTree,
    bits_used: usize,
    hashes_used: usize,
    bad: bool,
    matches: Vec<(u32, Txid)>,
}

impl Walk<'_> {
    /// Not deeper than the height, 15 at most.
    fn extract(&mut self, height: u32, position: u32) -> Hash {
        let Some(&parent_of_match) = self.tree.bits.get(self.bits_used) else {
            self.bad = true;
            return [0; 32];
        };
        self.bits_used += 1;
        if height == 0 || !parent_of_match {
            let Some(&hash) = self.tree.hashes.get(self.hashes_used) else {
                self.bad = true;
                return [0; 32];
            };
            self.hashes_used += 1;
            if height == 0 && parent_of_match {
                self.matches.push((position, Txid(hash)));
            }
            return hash;
        }
        let left = self.extract(height - 1, position * 2);
        let right = if position * 2 + 1 < width(self.tree.transactions, height - 1) {
            let right = self.extract(height - 1, position * 2 + 1);
            // The hashes of different transactions are different.
            self.bad |= right == left;
            right
        } else {
            left
        };
        hash_of_two(&left, &right)
    }
}

/// `CMerkleBlock`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleBlock {
    header: [u8; HEADER_SIZE],
    tree: PartialMerkleTree,
}

impl MerkleBlock {
    /// The proof for those of a block's transactions that `asked` names. `None` when `header` is none, when the block
    /// has no transactions, and when they are not those of the header.
    pub fn new(header: &[u8], txids: &[Txid], asked: impl Fn(&Txid) -> bool) -> Option<Self> {
        let leaves: Vec<_> = txids.iter().map(|txid| (*txid, asked(txid))).collect();
        let block = Self {
            header: header.try_into().ok()?,
            tree: PartialMerkleTree::new(&leaves)?,
        };
        (block.tree.extract_matches().0 == block.merkle_root()).then_some(block)
    }

    /// As it is sent.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.header.to_vec();
        self.tree.serialize(&mut out);
        out
    }

    /// Reads one; what follows it is left alone, as Core does.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, StreamError> {
        let mut reader = Reader(bytes);
        Ok(Self {
            header: reader.array()?,
            tree: PartialMerkleTree::unserialize(&mut reader)?,
        })
    }

    /// `hashMerkleRoot`.
    pub fn merkle_root(&self) -> [u8; 32] {
        let root = self
            .header
            .get(36..68)
            .and_then(|root| root.try_into().ok());
        root.unwrap_or_default()
    }

    /// The block's hash.
    pub fn hash(&self) -> [u8; 32] {
        hash256(&self.header)
    }

    /// `txn`.
    pub fn tree(&self) -> &PartialMerkleTree {
        &self.tree
    }
}

#[cfg(test)]
mod tests;
