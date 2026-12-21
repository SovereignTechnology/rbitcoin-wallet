//! A block header and its place in the chain.

use std::fmt;

use crate::hash::{BlockHash, sha256d};

/// The size of a serialized header.
pub const HEADER_SIZE: usize = 80;

/// The proof of work of the chain up to a block, as a number: comparing two compares the numbers.
pub type ChainWork = [u8; 32];

/// A block header and what the node says about the block's place.
///
/// The node makes a verbose header of the block's own record and one look at the active chain around it
/// (`rbitcoin:crates/rbitcoin-rpc/src/methods/chain.rs:436-468`, `:1091-1120`). That is not taken on trust: up to
/// 0.9.99 the members were read one after another, and in a reorg a reply could have another block's parent. The
/// header is put together again from the reply and hashed: a value of this type that was asked for by its hash
/// hashes to it, and its parent is the one in the hashed bytes (`spec/06` SE-042, `spec/04` CS-021;
/// [`Header::is_consistent`]).
///
/// `Debug` shows nothing: a wallet's rescan asks for headers of its own choice (`spec/06` SE-015).
#[derive(Clone, PartialEq, Eq)]
pub struct Header {
    /// The header's hash.
    pub hash: BlockHash,
    /// The parent's hash; `None` for a block without one.
    pub prev: Option<BlockHash>,
    /// The height, which the node leaves out when it does not know it. Not covered by the hash.
    pub height: Option<u32>,
    /// The node's `confirmations`: 1 for the tip, -1 for a block off the active chain
    /// (`rbitcoin:crates/rbitcoin-rpc/src/methods/chain.rs:685-751`). Not covered by the hash.
    pub confirmations: i64,
    /// The block's time.
    pub time: u32,
    /// The median of the last eleven times. Not covered by the hash.
    pub median_time: i64,
    /// The work of the chain up to the block. Not covered by the hash.
    pub chain_work: ChainWork,
    /// How many transactions the block has; 0 when the node has the header alone. Not covered by the hash.
    pub tx_count: u32,
    /// The header as it is serialized and hashed.
    pub bytes: [u8; HEADER_SIZE],
}

/// The target a compact `nBits` names, or `None` when it names none: a set sign bit, or one that does
/// not fit 32 bytes.
pub fn compact_to_target(bits: u32) -> Option<[u8; 32]> {
    let size = (bits >> 24) as usize;
    if bits & 0x0080_0000 != 0 {
        return None;
    }
    let mantissa = bits & 0x007f_ffff;
    let mut target = [0u8; 32];
    if size <= 3 {
        let shifted = mantissa >> (8 * (3 - size));
        target[31] = (shifted & 0xff) as u8;
        if size >= 2 {
            target[30] = ((shifted >> 8) & 0xff) as u8;
        }
        if size == 3 {
            target[29] = ((shifted >> 16) & 0xff) as u8;
        }
        return Some(target);
    }
    let offset = size - 3;
    if offset > 29 {
        return None;
    }
    target[29 - offset] = ((mantissa >> 16) & 0xff) as u8;
    target[30 - offset] = ((mantissa >> 8) & 0xff) as u8;
    target[31 - offset] = (mantissa & 0xff) as u8;
    Some(target)
}

/// Whether an 80-byte header is work that its `nBits` pays for: the hash does not exceed the target, and the
/// target is not easier than `floor` (a compact `nBits`), when one is given. The chain's genesis `nBits` is the
/// floor for mainnet and testnet; `None` checks the header against itself only.
pub fn pow_ok(header: &[u8], floor: Option<u32>) -> bool {
    let Ok(field) = <&[u8; 4]>::try_from(header.get(72..76).unwrap_or(&[0; 4])) else {
        return false;
    };
    let bits = u32::from_le_bytes(*field);
    let Some(target) = compact_to_target(bits) else {
        return false;
    };
    if let Some(floor) = floor {
        let Some(floor_target) = compact_to_target(floor) else {
            return false;
        };
        if target > floor_target {
            return false;
        }
    }
    let hash = sha256d(&[header]);
    let mut big_endian = hash;
    big_endian.reverse();
    big_endian <= target
}

impl fmt::Debug for Header {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Header").finish_non_exhaustive()
    }
}

impl Header {
    /// Whether the node says the block is on the active chain.
    pub fn is_active(&self) -> bool {
        self.confirmations >= 0
    }

    /// Whether the bytes hash to the hash, and name the parent as their parent.
    pub fn is_consistent(&self) -> bool {
        let no_parent = [0u8; 32];
        let parent = self.prev.as_ref().map_or(&no_parent, BlockHash::as_bytes);
        sha256d(&[&self.bytes]) == *self.hash.as_bytes()
            && self.bytes.get(4..36) == Some(&parent[..])
    }

    /// How much work the header shows: its `nBits` as a target, compared against `floor`
    /// (`pow_ok`).
    pub fn pow_ok(&self, floor: Option<u32>) -> bool {
        pow_ok(&self.bytes, floor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAINNET: u32 = 0x1d00_ffff;
    const SIGNET: u32 = 0x1e03_77ae;

    fn header(bits: u32, nonce: u32) -> [u8; HEADER_SIZE] {
        let mut bytes = [0u8; HEADER_SIZE];
        bytes[0] = 4;
        bytes[72..76].copy_from_slice(&bits.to_le_bytes());
        bytes[76..80].copy_from_slice(&nonce.to_le_bytes());
        bytes
    }

    /// CS-028: a header whose target is easier than the chain's genesis is refused, however well it meets its own.
    #[test]
    fn a_header_easier_than_the_floor_is_refused() {
        // Regtest's target lets about every second hash through: the first such nonce.
        let easy = (0..1000)
            .map(|nonce| header(0x207f_ffff, nonce))
            .find(|bytes| pow_ok(bytes, None));
        assert!(
            easy.is_some_and(
                |bytes| !pow_ok(&bytes, Some(MAINNET)) && !pow_ok(&bytes, Some(SIGNET))
            )
        );
        // `nBits` that name no target here, whatever the floor: an exponent past 32 bytes, and a set sign bit.
        for bits in [0x2100_ffff, 0x1d80_ffff] {
            for floor in [None, Some(MAINNET), Some(SIGNET)] {
                assert!(!pow_ok(&header(bits, 0), floor), "{bits:#x} {floor:?}");
            }
        }
        // The floors are targets, mainnet's the harder.
        assert!(compact_to_target(MAINNET) < compact_to_target(SIGNET));
    }
}
