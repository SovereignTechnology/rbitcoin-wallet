//! The hashes of taproot's script tree: `core:src/script/interpreter.cpp:1476-1478`, `:1882-1925`.

use crate::hash::HashWriter;
use crate::pubkey::XOnlyPubKey;
use crate::serialize::{Sink, write_bytes};

/// `TAPROOT_LEAF_MASK` (`core:src/script/interpreter.h:242`): the bits of a control block's first byte that are the leaf's
/// version. The other is the parity of the output key.
pub const LEAF_MASK: u8 = 0xfe;

/// `TAPROOT_LEAF_TAPSCRIPT` (`core:src/script/interpreter.h:243`): the version of a tapscript leaf.
pub const LEAF_TAPSCRIPT: u8 = 0xc0;

/// `TAPROOT_CONTROL_BASE_SIZE` (`core:src/script/interpreter.h:244`): the first byte and the internal key.
pub const CONTROL_BASE_SIZE: usize = 33;

/// `TAPROOT_CONTROL_NODE_SIZE` (`core:src/script/interpreter.h:245`).
pub const CONTROL_NODE_SIZE: usize = 32;

/// `TAPROOT_CONTROL_MAX_NODE_COUNT` (`core:src/script/interpreter.h:246`).
pub const CONTROL_MAX_NODE_COUNT: usize = 128;

/// `ComputeTapleafHash` (`core:src/script/interpreter.cpp:1882-1885`).
pub fn tapleaf_hash(leaf_version: u8, script: &[u8]) -> [u8; 32] {
    let mut hasher = HashWriter::tagged("TapLeaf");
    hasher.put(&[leaf_version]);
    write_bytes(&mut hasher, script);
    hasher.get_sha256()
}

/// `ComputeTapbranchHash` (`core:src/script/interpreter.cpp:1887-1896`): the lesser of the two first.
pub fn tapbranch_hash(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let (first, second) = if a < b { (a, b) } else { (b, a) };
    let mut hasher = HashWriter::tagged("TapBranch");
    hasher.put(first);
    hasher.put(second);
    hasher.get_sha256()
}

/// The parts of a control block.
struct Control<'a> {
    /// Whether the output key's Y coordinate is odd.
    parity: bool,
    internal_key: XOnlyPubKey,
    path: &'a [[u8; CONTROL_NODE_SIZE]],
}

impl<'a> Control<'a> {
    /// `None` for a control block whose size Core asserts against (`core:src/script/interpreter.cpp:1900-1902`): one that
    /// is not 33 bytes and 0 to 128 times 32.
    fn of(control: &'a [u8]) -> Option<Self> {
        let (base, path) = control.split_first_chunk::<CONTROL_BASE_SIZE>()?;
        let (path, rest) = path.as_chunks::<CONTROL_NODE_SIZE>();
        let [first, key @ ..] = base;
        (rest.is_empty() && path.len() <= CONTROL_MAX_NODE_COUNT).then_some(Self {
            parity: first & !LEAF_MASK != 0,
            internal_key: XOnlyPubKey(*key),
            path,
        })
    }

    fn merkle_root(&self, tapleaf_hash: &[u8; 32]) -> [u8; 32] {
        self.path
            .iter()
            .fold(*tapleaf_hash, |hash, node| tapbranch_hash(&hash, node))
    }
}

/// `ComputeTaprootMerkleRoot` (`core:src/script/interpreter.cpp:1898-1911`): the root of the tree in which a control
/// block's path leads to a leaf. `None`, where Core asserts, for a control block of another size.
pub fn merkle_root(control: &[u8], tapleaf_hash: &[u8; 32]) -> Option<[u8; 32]> {
    Control::of(control).map(|control| control.merkle_root(tapleaf_hash))
}

/// `VerifyTaprootCommitment` (`core:src/script/interpreter.cpp:1913-1925`): whether the output key commits to the leaf the
/// control block leads to.
pub fn verify_commitment(
    control: &[u8],
    output_key: &XOnlyPubKey,
    tapleaf_hash: &[u8; 32],
) -> bool {
    Control::of(control).is_some_and(|control| {
        output_key.check_tap_tweak(
            &control.internal_key,
            &control.merkle_root(tapleaf_hash),
            control.parity,
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_sizes() {
        for len in 0..5000usize {
            let expected = len >= 33 && (len - 33).is_multiple_of(32) && len <= 33 + 32 * 128;
            assert_eq!(
                merkle_root(&vec![0; len], &[1; 32]).is_some(),
                expected,
                "{len}"
            );
        }
        assert_eq!(merkle_root(&[0; 33], &[1; 32]), Some([1; 32]));
        assert_eq!(
            merkle_root(&[0; 65], &[1; 32]),
            Some(tapbranch_hash(&[0; 32], &[1; 32]))
        );
    }

    #[test]
    fn branches_are_sorted() {
        assert_eq!(
            tapbranch_hash(&[1; 32], &[2; 32]),
            tapbranch_hash(&[2; 32], &[1; 32])
        );
    }
}
