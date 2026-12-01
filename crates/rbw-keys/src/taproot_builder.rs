//! A taproot output from an internal key and a tree of scripts: `TaprootBuilder` and `TaprootSpendData`
//! (`core:src/script/signingprovider.h:32-154`, `core:src/script/signingprovider.cpp:358-500`, `:637-651`).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use crate::pubkey::XOnlyPubKey;
use crate::secret::redacted_debug;
use crate::taproot::{
    CONTROL_BASE_SIZE, CONTROL_MAX_NODE_COUNT, CONTROL_NODE_SIZE, LEAF_MASK, tapbranch_hash,
    tapleaf_hash,
};

/// The bytes of a control block. Core keeps them in sets ordered by `ShortestVectorFirstComparator`
/// (`core:src/script/signingprovider.h:32-40`): the shorter first, and those of one length by their bytes. That is the
/// order of this type.
#[derive(Clone, PartialEq, Eq, Hash, Default)]
pub struct ControlBlock(pub Vec<u8>);

impl Ord for ControlBlock {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0
            .len()
            .cmp(&other.0.len())
            .then_with(|| self.0.cmp(&other.0))
    }
}

impl PartialOrd for ControlBlock {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// A script in a tree. Core has its bytes.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct LeafScript(pub Vec<u8>);

/// `TaprootSpendData::scripts` (`core:src/script/signingprovider.h:48-54`): the control blocks of each script and leaf
/// version, the cheapest first.
pub type LeafScripts = BTreeMap<(LeafScript, u8), BTreeSet<ControlBlock>>;

/// One leaf of a tree, as `GetTreeTuples` gives it: its depth, its version and its script.
pub type TreeLeaf = (u8, u8, LeafScript);

/// What is needed to spend a taproot output: `TaprootSpendData` (`core:src/script/signingprovider.h:42-57`).
#[derive(Clone, PartialEq, Eq, Default)]
pub struct TaprootSpendData {
    /// The internal key of BIP341.
    pub internal_key: XOnlyPubKey,
    /// The Merkle root of the script tree, 0 without scripts.
    pub merkle_root: [u8; 32],
    /// The leaves that are known.
    pub scripts: LeafScripts,
}

impl TaprootSpendData {
    /// `Merge` (`core:src/script/signingprovider.cpp:375-388`): what is here stays, and what is missing comes from `other`,
    /// which is about the same output.
    pub fn merge(&mut self, other: Self) {
        if self.internal_key.is_null() && !other.internal_key.is_null() {
            self.internal_key = other.internal_key;
        }
        if self.merkle_root == [0; 32] && other.merkle_root != [0; 32] {
            self.merkle_root = other.merkle_root;
        }
        for (leaf, control_blocks) in other.scripts {
            self.scripts.entry(leaf).or_default().extend(control_blocks);
        }
    }
}

/// A leaf that is followed up the tree: `LeafInfo` (`core:src/script/signingprovider.h:64-69`).
#[derive(Clone)]
struct Leaf {
    script: Vec<u8>,
    version: u8,
    merkle_branch: Vec<[u8; 32]>,
}

/// A node and the leaves below it: `NodeInfo` (`core:src/script/signingprovider.h:72-79`).
#[derive(Clone)]
struct Node {
    hash: [u8; 32],
    leaves: Vec<Leaf>,
}

impl Node {
    /// `Combine` (`core:src/script/signingprovider.cpp:358-373`).
    fn combine(a: Self, b: Self) -> Self {
        let hash = tapbranch_hash(&a.hash, &b.hash);
        let mut leaves = a.leaves;
        for leaf in &mut leaves {
            leaf.merkle_branch.push(b.hash);
        }
        leaves.extend(b.leaves.into_iter().map(|mut leaf| {
            leaf.merkle_branch.push(a.hash);
            leaf
        }));
        Self { hash, leaves }
    }
}

/// What `Finalize` computes.
#[derive(Clone, Copy)]
struct Output {
    internal_key: XOnlyPubKey,
    output_key: XOnlyPubKey,
    parity: bool,
}

/// `TaprootBuilder` (`core:src/script/signingprovider.h:60-154`): takes the leaves of a script tree in depth-first order.
///
/// Each leaf carries its Merkle branch, so a tree takes up to 4 kB a leaf, whatever the size of the scripts. A tree from
/// outside is checked with [`TaprootBuilder::valid_depths`], which keeps no more than 129 flags.
///
/// Where Core asserts, the builder becomes invalid or the function returns `None` or `false`.
#[derive(Clone, Default)]
pub struct TaprootBuilder {
    invalid: bool,
    /// For each level that a right branch was taken from, the left one. No entry at the end is empty.
    branch: Vec<Option<Node>>,
    output: Option<Output>,
}

/// Two builders are equal when their trees are: the same leaves in the same order at the same depths
/// (`core:src/script/signingprovider.h:155`). The keys are not compared. Core asserts that both are complete; two that are
/// not are equal here.
impl PartialEq for TaprootBuilder {
    fn eq(&self, other: &Self) -> bool {
        self.tree_tuples() == other.tree_tuples()
    }
}

impl TaprootBuilder {
    /// A builder with no leaves.
    pub fn new() -> Self {
        Self::default()
    }

    /// `Add` (`core:src/script/signingprovider.cpp:439-450`): the next leaf. With `track`, it will be in
    /// [`TaprootBuilder::spend_data`].
    pub fn add(&mut self, depth: usize, script: &[u8], leaf_version: u8, track: bool) -> &mut Self {
        if leaf_version & !LEAF_MASK != 0 {
            self.invalid = true;
        }
        if self.invalid {
            return self;
        }
        let leaf = track.then(|| Leaf {
            script: script.to_vec(),
            version: leaf_version,
            merkle_branch: Vec::new(),
        });
        let node = Node {
            hash: tapleaf_hash(leaf_version, script),
            leaves: leaf.into_iter().collect(),
        };
        self.insert(node, depth);
        self
    }

    /// `AddOmitted` (`core:src/script/signingprovider.cpp:452-460`): a node of which only the hash is known.
    pub fn add_omitted(&mut self, depth: usize, hash: &[u8; 32]) -> &mut Self {
        if !self.invalid {
            let node = Node {
                hash: *hash,
                leaves: Vec::new(),
            };
            self.insert(node, depth);
        }
        self
    }

    /// `Insert` (`core:src/script/signingprovider.cpp:390-414`).
    fn insert(&mut self, mut node: Node, mut depth: usize) {
        self.output = None;
        // The first is Core's assertion. The second: "We cannot insert a leaf at a lower depth while a deeper branch is
        // unfinished."
        if depth > CONTROL_MAX_NODE_COUNT || depth.saturating_add(1) < self.branch.len() {
            self.invalid = true;
            return;
        }
        // There is nothing beyond `depth`, so an entry there is the last one.
        while let Some(sibling) = self.branch.get_mut(depth).and_then(Option::take) {
            node = Node::combine(node, sibling);
            self.branch.pop();
            let Some(above) = depth.checked_sub(1) else {
                // "Can't propagate further up than the root."
                self.invalid = true;
                return;
            };
            depth = above;
        }
        if self.branch.len() <= depth {
            self.branch.resize(depth.saturating_add(1), None);
        }
        if let Some(slot) = self.branch.get_mut(depth) {
            *slot = Some(node);
        }
    }

    /// `ValidDepths` (`core:src/script/signingprovider.cpp:416-437`): whether leaves at these depths, in this order, are a
    /// whole tree, or none. Nothing is hashed.
    pub fn valid_depths(depths: impl IntoIterator<Item = usize>) -> bool {
        // The logic of `insert`, with a flag for a node.
        let mut branch: Vec<bool> = Vec::new();
        for mut depth in depths {
            if depth > CONTROL_MAX_NODE_COUNT || depth.saturating_add(1) < branch.len() {
                return false;
            }
            while branch.get(depth).copied().unwrap_or(false) {
                branch.pop();
                let Some(above) = depth.checked_sub(1) else {
                    return false;
                };
                depth = above;
            }
            if branch.len() <= depth {
                branch.resize(depth.saturating_add(1), false);
            }
            if let Some(slot) = branch.get_mut(depth) {
                *slot = true;
            }
        }
        matches!(branch.as_slice(), [] | [true])
    }

    /// `IsValid` (`core:src/script/signingprovider.h:141`).
    pub fn is_valid(&self) -> bool {
        !self.invalid
    }

    /// `IsComplete` (`core:src/script/signingprovider.h:143`): whether there are no leaves, or a whole tree of them.
    pub fn is_complete(&self) -> bool {
        self.is_valid() && matches!(self.branch.as_slice(), [] | [Some(_)])
    }

    /// `HasScripts` (`core:src/script/signingprovider.h:153`).
    pub fn has_scripts(&self) -> bool {
        !self.branch.is_empty()
    }

    fn root(&self) -> Option<&Node> {
        self.branch.first().and_then(Option::as_ref)
    }

    /// `Finalize` (`core:src/script/signingprovider.cpp:462-471`): the output key. `None`, with nothing done, where Core
    /// asserts: for a builder that is not complete, and a key that is not fully valid.
    pub fn finalize(&mut self, internal_key: &XOnlyPubKey) -> Option<XOnlyPubKey> {
        if !self.is_complete() {
            return None;
        }
        let root = self.root().map(|node| node.hash);
        let (output_key, parity) = internal_key.create_tap_tweak(root.as_ref())?;
        self.output = Some(Output {
            internal_key: *internal_key,
            output_key,
            parity,
        });
        Some(output_key)
    }

    /// `GetOutput` (`core:src/script/signingprovider.cpp:473`): the output key. `None` before [`TaprootBuilder::finalize`].
    pub fn output_key(&self) -> Option<XOnlyPubKey> {
        self.output.map(|output| output.output_key)
    }

    /// `GetSpendData` (`core:src/script/signingprovider.cpp:475-500`). `None` before [`TaprootBuilder::finalize`].
    pub fn spend_data(&self) -> Option<TaprootSpendData> {
        let output = self.output?;
        let mut data = TaprootSpendData {
            internal_key: output.internal_key,
            ..TaprootSpendData::default()
        };
        if let Some(root) = self.root() {
            data.merkle_root = root.hash;
            for leaf in &root.leaves {
                let path = leaf.merkle_branch.as_flattened();
                let mut control = Vec::with_capacity(CONTROL_BASE_SIZE.saturating_add(path.len()));
                control.push(leaf.version | u8::from(output.parity));
                control.extend_from_slice(&output.internal_key.0);
                control.extend_from_slice(path);
                data.scripts
                    .entry((LeafScript(leaf.script.clone()), leaf.version))
                    .or_default()
                    .insert(ControlBlock(control));
            }
        }
        Some(data)
    }

    /// `GetTreeTuples` (`core:src/script/signingprovider.cpp:637-651`): the leaves that were added with `track`. They are a
    /// traversal of the same tree, but not in the order of [`TaprootBuilder::add`]: at each node the branch that was added
    /// last comes first. `None`, where Core asserts, for a builder that is not complete.
    pub fn tree_tuples(&self) -> Option<Vec<TreeLeaf>> {
        if !self.is_complete() {
            return None;
        }
        self.root()
            .map_or(&[][..], |root| &root.leaves)
            .iter()
            .map(|leaf| {
                let depth = u8::try_from(leaf.merkle_branch.len()).ok()?;
                Some((depth, leaf.version, LeafScript(leaf.script.clone())))
            })
            .collect()
    }
}

// A control block's path is hashes of `CONTROL_NODE_SIZE` bytes.
const _: () = assert!(CONTROL_NODE_SIZE == size_of::<[u8; 32]>());

redacted_debug! {
    ControlBlock => "ControlBlock",
    LeafScript => "LeafScript",
    TaprootSpendData => "TaprootSpendData",
    TaprootBuilder => "TaprootBuilder",
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::taproot::{LEAF_TAPSCRIPT, merkle_root, verify_commitment};

    fn built(depths: &[usize]) -> TaprootBuilder {
        let mut builder = TaprootBuilder::new();
        for (index, depth) in depths.iter().enumerate() {
            let script = [0x51, u8::try_from(index).unwrap()];
            builder.add(*depth, &script, LEAF_TAPSCRIPT, true);
        }
        builder
    }

    /// Every list of up to seven depths from 0 to 4.
    #[test]
    fn depths_and_the_builder_agree() {
        let mut complete = 0;
        for len in 0..=7u32 {
            for mut number in 0..5usize.pow(len) {
                let mut depths = Vec::new();
                for _ in 0..len {
                    depths.push(number % 5);
                    number /= 5;
                }
                let builder = built(&depths);
                assert_eq!(
                    TaprootBuilder::valid_depths(depths.iter().copied()),
                    builder.is_complete(),
                    "{depths:?}"
                );
                assert_eq!(builder.tree_tuples().is_some(), builder.is_complete());
                if builder.is_complete() {
                    complete += 1;
                    let leaves = builder.tree_tuples().unwrap();
                    assert_eq!(leaves.len(), depths.len());
                    // What comes out builds the same tree.
                    let mut again = TaprootBuilder::new();
                    for (depth, version, script) in &leaves {
                        again.add(usize::from(*depth), &script.0, *version, true);
                    }
                    assert_eq!(
                        again.root().map(|root| root.hash),
                        builder.root().map(|root| root.hash)
                    );
                    assert_eq!(again.tree_tuples().unwrap().len(), leaves.len());
                }
            }
        }
        // The empty list, and the trees of one to five leaves, of which there are 1, 1, 2, 5 and 14.
        assert!(complete > 24, "{complete}");
    }

    #[test]
    fn depth_limits() {
        // A comb: 1, 2, ..., 128, 128.
        let comb: Vec<usize> = (1..=128).chain([128]).collect();
        assert!(TaprootBuilder::valid_depths(comb.iter().copied()));
        let mut builder = built(&comb);
        assert!(builder.is_complete());
        assert!(builder.finalize(&XOnlyPubKey::NUMS_H).is_some());
        let data = builder.spend_data().unwrap();
        let longest = data.scripts.values().flatten().max().unwrap();
        assert_eq!(longest.0.len(), 33 + 32 * 128);

        assert!(!TaprootBuilder::valid_depths([129]));
        assert!(!TaprootBuilder::valid_depths([usize::MAX]));
        assert!(!built(&[129]).is_valid());
        assert!(!built(&[usize::MAX]).is_valid());
        // A leaf version with the parity bit.
        let mut builder = TaprootBuilder::new();
        assert!(!builder.add(0, &[], 0xc1, true).is_valid());
    }

    #[test]
    fn control_blocks_commit_to_their_leaves() {
        for depths in [&[0][..], &[1, 1], &[2, 2, 1], &[1, 3, 3, 2], &[2, 2, 2, 2]] {
            let mut builder = built(depths);
            assert!(builder.spend_data().is_none());
            assert!(builder.output_key().is_none());
            assert!(builder.finalize(&XOnlyPubKey::NUMS_H).is_some());
            let output = builder.output_key().unwrap();
            let data = builder.spend_data().unwrap();
            assert_eq!(data.scripts.len(), depths.len());
            for ((script, version), blocks) in &data.scripts {
                for block in blocks {
                    let leaf = tapleaf_hash(*version, &script.0);
                    assert!(verify_commitment(&block.0, &output, &leaf));
                    assert_eq!(merkle_root(&block.0, &leaf), Some(data.merkle_root));
                }
            }
        }
    }

    #[test]
    fn no_scripts_is_a_key_only_output() {
        let mut builder = TaprootBuilder::new();
        assert!(builder.is_complete() && !builder.has_scripts());
        assert!(builder.finalize(&XOnlyPubKey::NUMS_H).is_some());
        let data = builder.spend_data().unwrap();
        assert_eq!(data.merkle_root, [0; 32]);
        assert!(data.scripts.is_empty());
        assert_eq!(
            builder.output_key(),
            XOnlyPubKey::NUMS_H
                .create_tap_tweak(None)
                .map(|(key, _)| key)
        );
        assert_eq!(builder.tree_tuples(), Some(Vec::new()));
    }

    #[test]
    fn finalize_refuses_what_core_asserts_against() {
        assert!(built(&[1]).finalize(&XOnlyPubKey::NUMS_H).is_none());
        assert!(built(&[0, 0]).finalize(&XOnlyPubKey::NUMS_H).is_none());
        assert!(built(&[0]).finalize(&XOnlyPubKey([0xff; 32])).is_none());
        // A leaf more takes the output back.
        let mut builder = built(&[0]);
        assert!(builder.finalize(&XOnlyPubKey::NUMS_H).is_some());
        builder.add(0, &[], LEAF_TAPSCRIPT, true);
        assert!(builder.output_key().is_none() && builder.spend_data().is_none());
    }

    /// The order of the leaves is part of a PSBT's bytes: the branch added last comes first.
    #[test]
    fn leaves_come_out_last_branch_first() {
        let scripts = |depths: &[usize]| -> Vec<(u8, u8)> {
            built(depths)
                .tree_tuples()
                .unwrap()
                .into_iter()
                .map(|(depth, _, script)| (depth, script.0[1]))
                .collect()
        };
        assert_eq!(scripts(&[1, 1]), [(1, 1), (1, 0)]);
        assert_eq!(scripts(&[2, 2, 1]), [(1, 2), (2, 1), (2, 0)]);
        assert_eq!(scripts(&[1, 2, 2]), [(2, 2), (2, 1), (1, 0)]);
    }

    #[test]
    fn omitted_nodes_are_hashed_but_not_listed() {
        let mut builder = TaprootBuilder::new();
        builder
            .add(1, &[0x51], LEAF_TAPSCRIPT, true)
            .add_omitted(1, &tapleaf_hash(LEAF_TAPSCRIPT, &[0x52]));
        let mut whole = TaprootBuilder::new();
        whole
            .add(1, &[0x51], LEAF_TAPSCRIPT, true)
            .add(1, &[0x52], LEAF_TAPSCRIPT, true);
        assert!(builder.finalize(&XOnlyPubKey::NUMS_H).is_some());
        assert!(whole.finalize(&XOnlyPubKey::NUMS_H).is_some());
        assert_eq!(builder.output_key(), whole.output_key());
        assert_eq!(builder.tree_tuples().unwrap().len(), 1);
    }

    #[test]
    fn control_blocks_are_ordered_by_length_first() {
        let mut blocks = [
            ControlBlock(vec![0; 3]),
            ControlBlock(vec![9, 9]),
            ControlBlock(vec![1, 2]),
            ControlBlock(Vec::new()),
        ];
        blocks.sort();
        let lengths: Vec<_> = blocks.iter().map(|block| block.0.as_slice()).collect();
        assert_eq!(lengths, [&[][..], &[1, 2], &[9, 9], &[0, 0, 0]]);
    }

    #[test]
    fn merging_keeps_what_is_there() {
        let mut own = TaprootSpendData {
            internal_key: XOnlyPubKey([1; 32]),
            ..TaprootSpendData::default()
        };
        let block = |byte| BTreeSet::from([ControlBlock(vec![byte])]);
        own.scripts.insert((LeafScript(vec![1]), 0xc0), block(1));
        let mut other = TaprootSpendData {
            internal_key: XOnlyPubKey([2; 32]),
            merkle_root: [3; 32],
            ..TaprootSpendData::default()
        };
        other.scripts.insert((LeafScript(vec![1]), 0xc0), block(2));
        other.scripts.insert((LeafScript(vec![2]), 0xc0), block(3));
        own.merge(other);
        assert_eq!(own.internal_key, XOnlyPubKey([1; 32]));
        assert_eq!(own.merkle_root, [3; 32]);
        assert_eq!(own.scripts.len(), 2);
        assert_eq!(own.scripts[&(LeafScript(vec![1]), 0xc0)].len(), 2);
    }
}
