//! Taproot script trees: `InferTaprootTree` (`core:src/script/signingprovider.cpp:502-635`). The other way round is
//! [`TaprootBuilder`], which is in `rbw-keys`.

use rbw_keys::XOnlyPubKey;
use rbw_keys::taproot::{
    CONTROL_BASE_SIZE, CONTROL_NODE_SIZE, LEAF_MASK, merkle_root, tapbranch_hash, tapleaf_hash,
};
pub use rbw_keys::taproot_builder::{ControlBlock, LeafScript, TaprootBuilder, TaprootSpendData};

use crate::redacted_debug;

/// The most leaves [`infer_taproot_tree`] answers with. See there.
pub const MAX_INFERRED_LEAVES: usize = 1 << 15;

/// A leaf of an inferred tree.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TaprootLeaf<'a> {
    /// How deep it is in the tree.
    pub depth: usize,
    /// The script.
    pub script: &'a [u8],
    /// The leaf version.
    pub leaf_version: u8,
}

/// A node of the tree that is being inferred (`core:src/script/signingprovider.cpp:512-526`). The subtrees are positions in
/// the list of all nodes.
#[derive(Default)]
struct TreeNode<'a> {
    /// 0 when it is not known.
    hash: [u8; 32],
    sub: Option<[usize; 2]>,
    leaf: Option<(&'a [u8], u8)>,
    /// Whether it is known to be a leaf or to have children.
    explored: bool,
    /// Whether it has children.
    inner: bool,
    /// Whether its leaves have been answered.
    done: bool,
}

/// The nodes by position.
struct Tree<'a>(Vec<TreeNode<'a>>);

impl<'a> Tree<'a> {
    fn node(&mut self, position: usize) -> Option<&mut TreeNode<'a>> {
        self.0.get_mut(position)
    }

    fn push(&mut self, node: TreeNode<'a>) -> usize {
        let position = self.0.len();
        self.0.push(node);
        position
    }

    /// The subtree to go down into when its partner has this hash (`core:src/script/signingprovider.cpp:558-569`).
    fn descend(&mut self, subs: [usize; 2], partner: &[u8; 32]) -> Option<usize> {
        let [left, right] = subs;
        let hashes = [self.node(left)?.hash, self.node(right)?.hash];
        for (own, own_hash, other, other_hash) in [
            (left, hashes[0], right, hashes[1]),
            (right, hashes[1], left, hashes[0]),
        ] {
            if own_hash == *partner || (own_hash == [0; 32] && other_hash != *partner) {
                self.node(own)?.hash = *partner;
                return Some(other);
            }
        }
        // This probably requires a hash collision.
        None
    }

    /// Puts a leaf at the end of the path of its control block (`core:src/script/signingprovider.cpp:546-585`).
    fn place(&mut self, path: &[[u8; 32]], leaf: (&'a [u8], u8), hash: [u8; 32]) -> Option<()> {
        let mut position = 0;
        for partner in path.iter().rev() {
            let node = self.node(position)?;
            if node.explored && !node.inner {
                // A leaf has nothing below it.
                return None;
            }
            position = match node.sub {
                Some(subs) => self.descend(subs, partner)?,
                None => {
                    node.explored = true;
                    node.inner = true;
                    let left = self.push(TreeNode::default());
                    let right = self.push(TreeNode {
                        hash: *partner,
                        ..TreeNode::default()
                    });
                    self.node(position)?.sub = Some([left, right]);
                    left
                }
            };
        }
        let node = self.node(position)?;
        if node.sub.is_some() {
            // An inner node cannot become a leaf.
            return None;
        }
        node.explored = true;
        node.inner = false;
        node.leaf = Some(leaf);
        node.hash = hash;
        Some(())
    }

    /// The leaves from left to right (`core:src/script/signingprovider.cpp:589-634`).
    fn flatten(&mut self) -> Option<Vec<TaprootLeaf<'a>>> {
        let mut out = Vec::new();
        let mut stack = vec![0];
        while let Some(&position) = stack.last() {
            let node = self.node(position)?;
            if !node.explored {
                // The tree is incomplete.
                return None;
            }
            let Some([left, right]) = node.sub else {
                let (script, leaf_version) = node.leaf?;
                node.done = true;
                stack.pop();
                if out.len() >= MAX_INFERRED_LEAVES {
                    return None;
                }
                out.push(TaprootLeaf {
                    depth: stack.len(),
                    script,
                    leaf_version,
                });
                continue;
            };
            let hash = node.hash;
            let left_done = self.node(left)?.done;
            let other = self.node(right)?;
            if left_done
                && !other.done
                && !other.explored
                && other.hash != [0; 32]
                && tapbranch_hash(&other.hash, &other.hash) == hash
            {
                // Two identical subtrees have the same control blocks, which all led to the left one. The left one is
                // answered a second time.
                other.done = true;
                self.node(left)?.done = false;
            } else if left_done && other.done {
                other.done = false;
                self.node(left)?.done = false;
                self.node(position)?.done = true;
                stack.pop();
            } else if left_done {
                stack.push(right);
            } else {
                stack.push(left);
            }
        }
        Some(out)
    }
}

/// `InferTaprootTree` (`core:src/script/signingprovider.cpp:502-635`): the leaves of the tree of an output, from left to right.
/// `None` when the data is not that of the output, or is not the whole tree.
///
/// Two identical subtrees have the same control blocks. A tree of two of them, each of one more leaf and a tree of two of
/// them, and so on, doubles its leaves with every two levels: the spend data of a few hundred kilobytes stands for up to 2^65
/// leaves. Core answers all of them. Here the answer is `None` above [`MAX_INFERRED_LEAVES`].
pub fn infer_taproot_tree<'a>(
    spend_data: &'a TaprootSpendData,
    output: &XOnlyPubKey,
) -> Option<Vec<TaprootLeaf<'a>>> {
    let root = spend_data.merkle_root;
    let has_tree = root != [0; 32];
    let (tweaked, _parity) = spend_data
        .internal_key
        .create_tap_tweak(has_tree.then_some(&root))?;
    if tweaked != *output {
        return None;
    }
    if !has_tree {
        return Some(Vec::new());
    }
    let mut tree = Tree(vec![TreeNode {
        hash: root,
        ..TreeNode::default()
    }]);
    for ((LeafScript(script), leaf_version), control_blocks) in &spend_data.scripts {
        for ControlBlock(control) in control_blocks {
            // Records that make no sense, and those of another tree, are skipped. `merkle_root` is `None` for a control
            // block of a wrong size.
            let Some(first) = control.first() else {
                continue;
            };
            if leaf_version & !LEAF_MASK != 0 || first & LEAF_MASK != *leaf_version {
                continue;
            }
            let hash = tapleaf_hash(*leaf_version, script);
            if merkle_root(control, &hash) != Some(root) {
                continue;
            }
            let (path, _rest) = control
                .get(CONTROL_BASE_SIZE..)?
                .as_chunks::<CONTROL_NODE_SIZE>();
            tree.place(path, (script, *leaf_version), hash)?;
        }
    }
    tree.flatten()
}

redacted_debug! {
    TaprootLeaf<'_> => "TaprootLeaf",
}
