//! Taproot script trees: `TaprootBuilder`, `TaprootSpendData` and `InferTaprootTree`
//! (`core:src/script/signingprovider.h:32-164`, `core:src/script/signingprovider.cpp:358-651`).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use rbw_keys::XOnlyPubKey;
use rbw_keys::taproot::{
    CONTROL_BASE_SIZE, CONTROL_MAX_NODE_COUNT, CONTROL_NODE_SIZE, LEAF_MASK, merkle_root,
    tapbranch_hash, tapleaf_hash,
};

use crate::redacted_debug;

/// The most leaves [`infer_taproot_tree`] answers with. See there.
pub const MAX_INFERRED_LEAVES: usize = 1 << 15;

/// A control block. The order is `ShortestVectorFirstComparator`'s (`core:src/script/signingprovider.h:32-40`): the shorter
/// one first, and then by bytes.
#[derive(Clone, PartialEq, Eq)]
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
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct LeafScript(pub Vec<u8>);

/// What is needed to spend a taproot output: `TaprootSpendData` (`core:src/script/signingprovider.h:42-57`).
#[derive(Clone, PartialEq, Eq, Default)]
pub struct TaprootSpendData {
    /// The BIP341 internal key.
    pub internal_key: XOnlyPubKey,
    /// The Merkle root of the script tree, 0 if there are no scripts.
    pub merkle_root: [u8; 32],
    /// The control blocks of each script and leaf version. There is more than one only for a script that is in the tree
    /// more than once.
    pub scripts: BTreeMap<(LeafScript, u8), BTreeSet<ControlBlock>>,
}

impl TaprootSpendData {
    /// `Merge` (`core:src/script/signingprovider.cpp:375-388`): adds another one for the same output. What is there already
    /// stays.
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

/// A leaf that is tracked (`core:src/script/signingprovider.h:64-69`).
#[derive(Clone)]
struct LeafInfo {
    script: Vec<u8>,
    leaf_version: u8,
    /// The hashing partners above this leaf.
    merkle_branch: Vec<[u8; 32]>,
}

/// A node of the tree (`core:src/script/signingprovider.h:72-79`).
#[derive(Clone)]
struct NodeInfo {
    hash: [u8; 32],
    /// The leaves below. Their branches lead up to this node.
    leaves: Vec<LeafInfo>,
}

/// `Combine` (`core:src/script/signingprovider.cpp:358-373`).
fn combine(a: NodeInfo, b: NodeInfo) -> NodeInfo {
    let hash = tapbranch_hash(&a.hash, &b.hash);
    let mut leaves = a.leaves;
    for leaf in &mut leaves {
        leaf.merkle_branch.push(b.hash);
    }
    leaves.extend(b.leaves.into_iter().map(|mut leaf| {
        leaf.merkle_branch.push(a.hash);
        leaf
    }));
    NodeInfo { hash, leaves }
}

/// Makes taproot outputs from an internal key and a script tree: `TaprootBuilder`
/// (`core:src/script/signingprovider.h:59-156`).
///
/// The leaves are added from left to right, each with its depth. The state is the left siblings that wait for their
/// partner, one for each level above the leaf that was added last.
#[derive(Clone)]
pub struct TaprootBuilder {
    valid: bool,
    branch: Vec<Option<NodeInfo>>,
    internal_key: XOnlyPubKey,
    output_key: XOnlyPubKey,
    parity: bool,
}

impl Default for TaprootBuilder {
    fn default() -> Self {
        Self {
            valid: true,
            branch: Vec::new(),
            internal_key: XOnlyPubKey::default(),
            output_key: XOnlyPubKey::default(),
            parity: false,
        }
    }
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
    /// A builder without leaves.
    pub fn new() -> Self {
        Self::default()
    }

    /// `Insert` (`core:src/script/signingprovider.cpp:390-414`). Core asserts that the depth is at most 128; a greater one
    /// makes the builder invalid here.
    fn insert(&mut self, mut node: NodeInfo, mut depth: usize) {
        // A leaf cannot come at a lower depth while a deeper branch is unfinished: that is no depth-first order.
        if depth > CONTROL_MAX_NODE_COUNT || depth.saturating_add(1) < self.branch.len() {
            self.valid = false;
            return;
        }
        // Combine with the left sibling, and go on one level up with the result.
        while self.branch.len() > depth {
            let Some(Some(sibling)) = self.branch.pop_if(|entry| entry.is_some()) else {
                break;
            };
            node = combine(node, sibling);
            let Some(up) = depth.checked_sub(1) else {
                // There is nothing above the root.
                self.valid = false;
                return;
            };
            depth = up;
        }
        if self.branch.len() <= depth {
            self.branch.resize(depth.saturating_add(1), None);
        }
        if let Some(entry) = self.branch.get_mut(depth) {
            *entry = Some(node);
        }
    }

    /// `Add` (`core:src/script/signingprovider.cpp:439-450`): the next leaf. One that is not tracked is in no answer of
    /// [`TaprootBuilder::spend_data`]. Core asserts that the lowest bit of the version is 0; another one makes the builder
    /// invalid here.
    pub fn add(&mut self, depth: usize, script: &[u8], leaf_version: u8, track: bool) -> &mut Self {
        if !self.valid {
            return self;
        }
        if leaf_version & !LEAF_MASK != 0 {
            self.valid = false;
            return self;
        }
        let leaf = track.then(|| LeafInfo {
            script: script.to_vec(),
            leaf_version,
            merkle_branch: Vec::new(),
        });
        let node = NodeInfo {
            hash: tapleaf_hash(leaf_version, script),
            leaves: leaf.into_iter().collect(),
        };
        self.insert(node, depth);
        self
    }

    /// `AddOmitted` (`core:src/script/signingprovider.cpp:452-460`): the next subtree, of which only the hash is known.
    pub fn add_omitted(&mut self, depth: usize, hash: &[u8; 32]) -> &mut Self {
        if self.valid {
            let node = NodeInfo {
                hash: *hash,
                leaves: Vec::new(),
            };
            self.insert(node, depth);
        }
        self
    }

    /// `IsValid` (`core:src/script/signingprovider.h:141`).
    pub fn is_valid(&self) -> bool {
        self.valid
    }

    /// `IsComplete` (`core:src/script/signingprovider.h:143`): whether there is a whole tree, or none at all.
    pub fn is_complete(&self) -> bool {
        self.valid && matches!(self.branch.as_slice(), [] | [Some(_)])
    }

    /// `HasScripts` (`core:src/script/signingprovider.h:153`).
    pub fn has_scripts(&self) -> bool {
        !self.branch.is_empty()
    }

    /// The root of a complete tree that is not empty.
    fn root(&self) -> Option<&NodeInfo> {
        match self.branch.as_slice() {
            [Some(root)] if self.valid => Some(root),
            _ => None,
        }
    }

    /// `Finalize` (`core:src/script/signingprovider.cpp:462-471`) and `GetOutput` (`:473`): the output key. `None`, where
    /// Core asserts, when the tree is not complete or the internal key is not fully valid.
    pub fn finalize(&mut self, internal_key: &XOnlyPubKey) -> Option<XOnlyPubKey> {
        if !self.is_complete() {
            return None;
        }
        let (output_key, parity) =
            internal_key.create_tap_tweak(self.root().map(|root| &root.hash))?;
        self.internal_key = *internal_key;
        self.output_key = output_key;
        self.parity = parity;
        Some(output_key)
    }

    /// `ValidDepths` (`core:src/script/signingprovider.cpp:416-437`): whether leaves at these depths make a whole tree.
    pub fn valid_depths(depths: &[usize]) -> bool {
        let mut branch: Vec<bool> = Vec::new();
        for &leaf in depths {
            let mut depth = leaf;
            if depth > CONTROL_MAX_NODE_COUNT || depth.saturating_add(1) < branch.len() {
                return false;
            }
            while branch.len() > depth && branch.last() == Some(&true) {
                branch.pop();
                let Some(up) = depth.checked_sub(1) else {
                    return false;
                };
                depth = up;
            }
            if branch.len() <= depth {
                branch.resize(depth.saturating_add(1), false);
            }
            if let Some(entry) = branch.get_mut(depth) {
                *entry = true;
            }
        }
        matches!(branch.as_slice(), [] | [true])
    }

    /// `GetSpendData` (`core:src/script/signingprovider.cpp:475-500`). `None`, where Core asserts, before
    /// [`TaprootBuilder::finalize`].
    pub fn spend_data(&self) -> Option<TaprootSpendData> {
        if !self.is_complete() || !self.output_key.is_fully_valid() {
            return None;
        }
        let mut out = TaprootSpendData {
            internal_key: self.internal_key,
            ..TaprootSpendData::default()
        };
        if let Some(root) = self.root() {
            out.merkle_root = root.hash;
            for leaf in &root.leaves {
                let mut control = vec![leaf.leaf_version | u8::from(self.parity)];
                control.extend_from_slice(&self.internal_key.0);
                control.extend(leaf.merkle_branch.iter().flatten());
                out.scripts
                    .entry((LeafScript(leaf.script.clone()), leaf.leaf_version))
                    .or_default()
                    .insert(ControlBlock(control));
            }
        }
        Some(out)
    }

    /// `GetTreeTuples` (`core:src/script/signingprovider.cpp:637-651`): the depth, the version and the script of each tracked
    /// leaf. Of two siblings the right one comes first, as `Insert` combines them in that order (`:403`). `None`, where Core
    /// asserts, when the tree is not complete.
    pub fn tree_tuples(&self) -> Option<Vec<(u8, u8, LeafScript)>> {
        if !self.is_complete() {
            return None;
        }
        self.root()
            .map(|root| root.leaves.as_slice())
            .unwrap_or_default()
            .iter()
            .map(|leaf| {
                let depth = u8::try_from(leaf.merkle_branch.len()).ok()?;
                Some((depth, leaf.leaf_version, LeafScript(leaf.script.clone())))
            })
            .collect()
    }
}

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
/// A tree of two identical subtrees, each of two identical subtrees, and so on, is described by one control block and has
/// two to the power of its depth leaves, up to 2^128. Core answers all of them. Here the answer is `None` above
/// [`MAX_INFERRED_LEAVES`].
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
    ControlBlock => "ControlBlock",
    LeafScript => "LeafScript",
    TaprootSpendData => "TaprootSpendData",
    TaprootBuilder => "TaprootBuilder",
    TaprootLeaf<'_> => "TaprootLeaf",
}
