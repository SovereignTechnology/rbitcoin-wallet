//! Taproot outputs: leaf and branch hashes, the tweak of the internal key, the builder's tree (validity, Merkle root,
//! output key and its parity, control blocks) and the check of a control block.

use std::collections::{BTreeMap, BTreeSet};

use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::{Parity, XOnlyPublicKey};
use bitcoin::taproot::{
    ControlBlock as RbControlBlock, LeafVersion, TapTweakHash, TaprootBuilder as RbBuilder,
};
use bitcoin::{ScriptBuf, TapLeafHash, TapNodeHash};
use rbw_keys::XOnlyPubKey;
use rbw_keys::taproot::{tapbranch_hash, tapleaf_hash, verify_commitment};
use rbw_keys::taproot_builder::TaprootBuilder;

use crate::draw::{Ctx, Rng};
use crate::known::LEAF_VERSION_ANNEX;
use crate::report::{Area, h};

#[derive(Clone)]
pub enum Leaf {
    Script(Vec<u8>, u8),
    Hidden([u8; 32]),
}

/// The depths of the leaves of a random binary tree of `n` leaves, in depth-first order.
pub fn shape(rng: &mut Rng, n: usize, depth: usize, out: &mut Vec<usize>) {
    if n <= 1 {
        out.push(depth);
    } else {
        let left = rng.range(1, n - 1);
        shape(rng, left, depth + 1, out);
        shape(rng, n - left, depth + 1, out);
    }
}

/// A leaf version: tapscript's mostly, else any even one but the annex tag.
pub fn leaf_version(rng: &mut Rng) -> u8 {
    if rng.chance(3, 4) {
        0xc0
    } else {
        loop {
            let version = rng.u8() & 0xfe;
            if version != 0x50 {
                return version;
            }
        }
    }
}

/// An x-only key that is a point.
pub fn x_only(rng: &mut Rng) -> [u8; 32] {
    loop {
        let bytes = rng.array::<32>();
        if XOnlyPublicKey::from_slice(&bytes).is_ok() {
            return bytes;
        }
    }
}

/// A random tree's leaves. A few cases are a caterpillar of 128 to 130 leaves, which reaches depth 127 to 129.
fn tree(rng: &mut Rng, case: u64) -> Vec<(usize, Leaf)> {
    let mut depths = Vec::new();
    match case % 50 {
        0 => {}
        1 => {
            let n = rng.range(128, 130);
            depths = (1..n).collect();
            depths.push(n - 1);
        }
        2..=7 => {
            // Any depths, which are mostly not a tree.
            depths = (0..rng.range(1, 7)).map(|_| rng.below(5)).collect();
        }
        _ => {
            let n = if rng.chance(1, 10) {
                rng.range(9, 40)
            } else {
                rng.range(1, 8)
            };
            shape(rng, n, 0, &mut depths);
        }
    }
    let mut leaves: Vec<(usize, Leaf)> = Vec::with_capacity(depths.len());
    for depth in depths {
        let leaf = if rng.chance(1, 10) {
            Leaf::Hidden(rng.array())
        } else if rng.chance(1, 10) && !leaves.is_empty() {
            // The same script and version as an earlier leaf: one leaf with two control blocks.
            leaves[rng.below(leaves.len())].1.clone()
        } else if rng.chance(1, 200) {
            let len = rng.range(0, 40);
            Leaf::Script(rng.bytes(len), 0x50)
        } else {
            let len = rng.length(40);
            Leaf::Script(rng.bytes(len), leaf_version(rng))
        };
        leaves.push((depth, leaf));
    }
    leaves
}

/// The control blocks of each leaf, by script and version.
type Blocks = BTreeMap<(Vec<u8>, u8), BTreeSet<Vec<u8>>>;

pub fn case(area: &mut Area, ctx: &Ctx, case: u64) {
    let mut rng = ctx.rng("taproot-tree", case);
    let leaves = tree(&mut rng, case);
    let internal = if rng.chance(1, 20) {
        rng.array::<32>()
    } else {
        x_only(&mut rng)
    };

    if leaves
        .iter()
        .any(|(_, leaf)| matches!(leaf, Leaf::Script(_, 0x50)))
    {
        // rust-bitcoin has no leaf version 0x50; Core's builder takes any even version.
        area.skip(LEAF_VERSION_ANNEX);
        area.confirm(
            LEAF_VERSION_ANNEX,
            LeafVersion::from_consensus(0x50).is_err(),
        );
        return;
    }

    // The two hashes, on their own.
    let (a, b) = (rng.array::<32>(), rng.array::<32>());
    area.eq(
        "branch hash",
        h(tapbranch_hash(&a, &b)),
        h(TapNodeHash::from_node_hashes(
            TapNodeHash::from_byte_array(a),
            TapNodeHash::from_byte_array(b),
        )
        .to_byte_array()),
    );
    area.eq(
        "branch hash of a node with itself",
        h(tapbranch_hash(&a, &a)),
        h(TapNodeHash::from_node_hashes(
            TapNodeHash::from_byte_array(a),
            TapNodeHash::from_byte_array(a),
        )
        .to_byte_array()),
    );
    for (_, leaf) in &leaves {
        if let Leaf::Script(script, version) = leaf {
            let theirs = LeafVersion::from_consensus(*version).map(|version| {
                TapLeafHash::from_script(&ScriptBuf::from_bytes(script.clone()), version)
                    .to_byte_array()
            });
            area.eq(
                "leaf hash",
                Some(h(tapleaf_hash(*version, script))),
                theirs.ok().map(h),
            );
        }
    }

    let mut ours = TaprootBuilder::new();
    for (depth, leaf) in &leaves {
        match leaf {
            Leaf::Script(script, version) => ours.add(*depth, script, *version, true),
            Leaf::Hidden(hash) => ours.add_omitted(*depth, hash),
        };
    }
    let mut theirs = Ok(RbBuilder::new());
    for (depth, leaf) in &leaves {
        theirs = theirs.and_then(|builder| {
            let depth = u8::try_from(*depth).unwrap_or(u8::MAX);
            match leaf {
                Leaf::Script(script, version) => builder.add_leaf_with_ver(
                    depth,
                    ScriptBuf::from_bytes(script.clone()),
                    LeafVersion::from_consensus(*version).expect("not 0x50, even"),
                ),
                Leaf::Hidden(hash) => {
                    builder.add_hidden_node(depth, TapNodeHash::from_byte_array(*hash))
                }
            }
        });
    }
    area.eq("tree is valid", ours.is_valid(), theirs.is_ok());
    let Ok(theirs) = theirs else {
        return;
    };
    area.eq(
        "tree is complete",
        ours.is_complete(),
        theirs.is_finalizable() || leaves.is_empty(),
    );
    if !ours.is_complete() {
        return;
    }

    let Ok(internal_key) = XOnlyPublicKey::from_slice(&internal) else {
        // Not a point: Core's `Finalize` asserts; ours answers nothing.
        area.check(ours.finalize(&XOnlyPubKey(internal)).is_none(), || {
            "an internal key that is not a point was taken".to_owned()
        });
        return;
    };

    let output = ours.finalize(&XOnlyPubKey(internal));
    let data = ours.spend_data();
    let info = theirs.finalize(&ctx.secp, internal_key);
    let (Some(output), Some(data), Ok(info)) = (output, data, info) else {
        area.check(false, || "one side did not finalize".to_owned());
        return;
    };
    area.eq(
        "output key",
        h(output.0),
        h(info.output_key().to_x_only_public_key().serialize()),
    );
    let root = (data.merkle_root != [0; 32]).then_some(data.merkle_root);
    area.eq(
        "merkle root",
        root.map(h),
        info.merkle_root().map(|root| h(root.to_byte_array())),
    );
    area.eq(
        "tweak hash",
        h(XOnlyPubKey(internal).tap_tweak_hash(root.as_ref())),
        h(TapTweakHash::from_key_and_tweak(internal_key, info.merkle_root()).to_byte_array()),
    );
    let parity = XOnlyPubKey(internal)
        .create_tap_tweak(root.as_ref())
        .map(|(_, odd)| odd);
    area.eq(
        "output key parity",
        parity,
        Some(info.output_key_parity() == Parity::Odd),
    );

    let ours_blocks: Blocks = data
        .scripts
        .iter()
        .map(|((script, version), blocks)| {
            (
                (script.0.clone(), *version),
                blocks.iter().map(|block| block.0.clone()).collect(),
            )
        })
        .collect();
    let theirs_blocks: Blocks = info
        .script_map()
        .iter()
        .map(|((script, version), branches)| {
            (
                (script.to_bytes(), version.to_consensus()),
                branches
                    .iter()
                    .map(|branch| {
                        RbControlBlock {
                            leaf_version: *version,
                            output_key_parity: info.output_key_parity(),
                            internal_key,
                            merkle_branch: branch.clone(),
                        }
                        .serialize()
                    })
                    .collect(),
            )
        })
        .collect();
    area.check(ours_blocks == theirs_blocks, || {
        format!(
            "control blocks: ours {} leaves, rust-bitcoin {} leaves",
            ours_blocks.len(),
            theirs_blocks.len()
        )
    });

    // Each control block proves its leaf, to both; then one with a bit changed.
    let output_key = info.output_key().to_x_only_public_key();
    for ((script, _), blocks) in &ours_blocks {
        for block in blocks {
            check_block(area, ctx, block, script, &output.0, output_key);
            let mut changed = block.clone();
            let at = rng.below(changed.len());
            changed[at] ^= 1 << rng.below(8);
            check_block(area, ctx, &changed, script, &output.0, output_key);
        }
    }
}

/// Whether a control block commits to a leaf, to both sides.
fn check_block(
    area: &mut Area,
    ctx: &Ctx,
    block: &[u8],
    script: &[u8],
    output: &[u8; 32],
    output_key: XOnlyPublicKey,
) {
    let block_version = block[0] & 0xfe;
    if block_version == 0x50 {
        area.skip(LEAF_VERSION_ANNEX);
        return;
    }
    // The leaf hash is of the version in the control block, as Core's `VerifyTaprootCommitment` caller computes it.
    let ours = verify_commitment(
        block,
        &XOnlyPubKey(*output),
        &tapleaf_hash(block_version, script),
    );
    let theirs = RbControlBlock::decode(block).is_ok_and(|decoded| {
        decoded.verify_taproot_commitment(
            &ctx.secp,
            output_key,
            &ScriptBuf::from_bytes(script.to_vec()),
        )
    });
    area.eq("control block commits", ours, theirs);
}
