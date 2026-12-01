//! PSBTs with everything in them, made from a seed.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use rbw_keys::signature_data::{MuSig2Shares, SigPair};
use rbw_keys::taproot_builder::{ControlBlock, LeafScript};
use rbw_keys::{
    ExtKey, ExtPubKey, KeyOriginInfo, OutPoint, PubKey, Script, Transaction, TxIn, TxOut, Txid,
    XOnlyPubKey,
};
use rbw_psbt::{
    GlobalXpub, PartiallySignedTransaction, ProprietaryRecords, PsbtInput, PsbtOutput,
    PsbtProprietary, PsbtVersion, TapTree, TxModifiable, UnknownRecords,
};

use crate::bytes::{compact, pub_key, signature, uncompressed};
use crate::rng::Rng;

/// The generator.
pub struct Generator {
    /// Its numbers.
    pub rng: Rng,
    keys: Vec<PubKey>,
    compressed: Vec<PubKey>,
    xpubs: Vec<ExtPubKey>,
    signatures: Vec<Vec<u8>>,
}

impl Generator {
    /// A generator. The same seed gives the same PSBTs.
    pub fn new(seed: u64) -> Self {
        let compressed: Vec<PubKey> = (1..=6).map(pub_key).collect();
        let mut keys = compressed.clone();
        keys.extend((1..=2).map(uncompressed));
        let xpubs = (1..=4u8)
            .map(|byte| {
                let mut xpub = ExtKey::from_seed(&[byte; 32]).unwrap().neuter();
                xpub.version = [4, 0x88, 0xb2, 0x1e];
                xpub
            })
            .collect();
        Self {
            rng: Rng::new(seed),
            keys,
            compressed,
            xpubs,
            signatures: (1..=4).map(signature).collect(),
        }
    }

    /// Bytes, few most of the time.
    fn some_bytes(&mut self, least: usize) -> Vec<u8> {
        let most = if self.rng.one_in(20) { 300 } else { 12 };
        let len = least + self.rng.below(most);
        self.rng.bytes(len)
    }

    fn script(&mut self) -> Script {
        self.some_bytes(1).into()
    }

    fn origin(&mut self) -> KeyOriginInfo {
        KeyOriginInfo {
            fingerprint: self.rng.array(),
            path: (0..self.rng.below(4))
                .map(|_| u32::from_le_bytes(self.rng.array()))
                .collect(),
        }
    }

    fn number(&mut self) -> u32 {
        u32::from_le_bytes(self.rng.array())
    }

    fn map<K: Ord, V>(&mut self, mut entry: impl FnMut(&mut Self) -> (K, V)) -> BTreeMap<K, V> {
        (0..self.rng.below(4)).map(|_| entry(self)).collect()
    }

    fn key(&mut self) -> PubKey {
        *self.rng.pick(&self.keys)
    }

    fn compressed(&mut self) -> PubKey {
        *self.rng.pick(&self.compressed)
    }

    fn hd_keypaths(&mut self) -> BTreeMap<PubKey, KeyOriginInfo> {
        self.map(|all| (all.key(), all.origin()))
    }

    fn tap_bip32_paths(&mut self) -> BTreeMap<XOnlyPubKey, (BTreeSet<[u8; 32]>, KeyOriginInfo)> {
        self.map(|all| {
            let hashes = (0..all.rng.below(3)).map(|_| all.rng.array()).collect();
            (XOnlyPubKey(all.rng.array()), (hashes, all.origin()))
        })
    }

    fn participants(&mut self) -> BTreeMap<PubKey, Vec<PubKey>> {
        self.map(|all| {
            let participants = (0..all.rng.below(4)).map(|_| all.compressed()).collect();
            (all.compressed(), participants)
        })
    }

    fn shares<T>(&mut self, share: fn(&mut Rng) -> T) -> MuSig2Shares<T> {
        let mut shares = MuSig2Shares::new();
        for _ in 0..self.rng.below(5) {
            let leaf = match self.rng.below(3) {
                0 => [0; 32],
                byte => [u8::try_from(byte).unwrap(); 32],
            };
            let key = (self.compressed(), leaf);
            let participant = self.compressed();
            let value = share(&mut self.rng);
            shares.entry(key).or_default().insert(participant, value);
        }
        shares
    }

    fn unknown(&mut self) -> UnknownRecords {
        self.map(|all| {
            let mut key = vec![0x20 + u8::try_from(all.rng.below(0xd0)).unwrap()];
            if all.rng.one_in(4) {
                key = compact(253 + all.rng.below(100_000));
            }
            key.extend(all.some_bytes(0));
            (key, all.some_bytes(0))
        })
    }

    fn proprietary(&mut self) -> ProprietaryRecords {
        (0..self.rng.below(3))
            .map(|_| {
                let identifier = self.some_bytes(0);
                let subtype = self.rng.below(300);
                let mut key = vec![0xfc];
                key.extend(compact(identifier.len()));
                key.extend_from_slice(&identifier);
                key.extend(compact(subtype));
                key.extend(self.some_bytes(0));
                PsbtProprietary {
                    subtype: u64::try_from(subtype).unwrap(),
                    identifier,
                    key,
                    value: self.some_bytes(0),
                }
            })
            .collect()
    }

    /// A tree of up to ten leaves.
    fn tree(&mut self) -> TapTree {
        let mut depths = vec![0u8];
        for _ in 0..self.rng.below(10) {
            let at = self.rng.below(depths.len());
            let below = depths[at] + 1;
            depths[at] = below;
            depths.insert(at, below);
        }
        let leaves = depths
            .into_iter()
            .map(|depth| {
                let version = self.rng.array::<1>()[0] & 0xfe;
                (depth, version, LeafScript(self.some_bytes(0)))
            })
            .collect();
        TapTree::new(leaves).unwrap()
    }

    /// Fills in an input: each field with an even chance. Nothing final, no lock time and nothing of the transaction.
    pub fn fill_input(&mut self, input: &mut PsbtInput) {
        if self.rng.one_in(2) {
            input.witness_utxo = TxOut {
                value: i64::from(self.number()),
                script_pub_key: self.script(),
            };
        }
        if self.rng.one_in(2) {
            input.redeem_script = self.script();
        }
        if self.rng.one_in(2) {
            input.witness_script = self.script();
        }
        input.hd_keypaths = self.hd_keypaths();
        input.partial_sigs = self.map(|all| {
            let pub_key = all.key();
            let signature = all.rng.pick(&all.signatures).clone();
            (pub_key.id(), SigPair { pub_key, signature })
        });
        input.ripemd160_preimages = self.map(|all| (all.rng.array(), all.some_bytes(0)));
        input.sha256_preimages = self.map(|all| (all.rng.array(), all.some_bytes(0)));
        input.hash160_preimages = self.map(|all| (all.rng.array(), all.some_bytes(0)));
        input.hash256_preimages = self.map(|all| (all.rng.array(), all.some_bytes(0)));
        if self.rng.one_in(2) {
            let len = 64 + self.rng.below(2);
            input.tap_key_sig = self.rng.bytes(len);
        }
        input.tap_script_sigs = self.map(|all| {
            let len = 64 + all.rng.below(2);
            let key = (XOnlyPubKey(all.rng.array()), all.rng.array());
            (key, all.rng.bytes(len))
        });
        input.tap_scripts = self.map(|all| {
            let blocks = (0..1 + all.rng.below(3)).map(|_| {
                let len = 33 + 32 * all.rng.below(4);
                ControlBlock(all.rng.bytes(len))
            });
            let blocks = blocks.collect();
            let version = all.rng.array::<1>()[0];
            ((LeafScript(all.some_bytes(0)), version), blocks)
        });
        input.tap_bip32_paths = self.tap_bip32_paths();
        if self.rng.one_in(2) {
            input.tap_internal_key = XOnlyPubKey(self.rng.array());
        }
        if self.rng.one_in(2) {
            input.tap_merkle_root = self.rng.array();
        }
        input.musig2_participants = self.participants();
        input.musig2_pub_nonces = self.shares(|rng| rng.bytes(66));
        input.musig2_partial_sigs = self.shares(Rng::array);
        input.unknown = self.unknown();
        input.proprietary = self.proprietary();
        if self.rng.one_in(2) {
            input.sighash_type = Some(i32::from_le_bytes(self.rng.array()));
        }
    }

    /// Fills in an output, without its amount and script.
    pub fn fill_output(&mut self, output: &mut PsbtOutput) {
        if self.rng.one_in(2) {
            output.redeem_script = self.script();
        }
        if self.rng.one_in(2) {
            output.witness_script = self.script();
        }
        output.hd_keypaths = self.hd_keypaths();
        if self.rng.one_in(2) {
            output.tap_internal_key = match self.rng.below(2) {
                0 => XOnlyPubKey(self.rng.array()),
                _ => XOnlyPubKey::from_pub_key(&self.compressed()).unwrap(),
            };
        }
        if self.rng.one_in(2) {
            output.tap_tree = self.tree();
        }
        output.tap_bip32_paths = self.tap_bip32_paths();
        output.musig2_participants = self.participants();
        output.unknown = self.unknown();
        output.proprietary = self.proprietary();
    }

    /// A transaction that an input can spend, without witnesses.
    fn previous(&mut self) -> Transaction {
        Transaction {
            version: self.number(),
            inputs: (0..1 + self.rng.below(2))
                .map(|_| TxIn {
                    prevout: OutPoint {
                        txid: Txid(self.rng.array()),
                        index: self.number(),
                    },
                    script_sig: self.script(),
                    sequence: self.number(),
                    witness: Vec::new(),
                })
                .collect(),
            outputs: (0..1 + self.rng.below(3))
                .map(|_| TxOut {
                    value: i64::from(self.number()),
                    script_pub_key: self.script(),
                })
                .collect(),
            lock_time: self.number(),
        }
    }

    /// A PSBT that has nothing but its transaction, and the previous transactions.
    fn bare(&mut self, version: PsbtVersion) -> PartiallySignedTransaction {
        let mut transaction = Transaction {
            version: self.number(),
            lock_time: self.number(),
            ..Transaction::default()
        };
        let mut previous = Vec::new();
        for _ in 0..self.rng.below(4) {
            let spent = self.previous();
            transaction.inputs.push(TxIn {
                prevout: OutPoint {
                    txid: spent.txid(),
                    index: u32::try_from(self.rng.below(spent.outputs.len())).unwrap(),
                },
                sequence: self.number(),
                ..TxIn::default()
            });
            previous.push(spent);
        }
        for _ in 0..self.rng.below(4) {
            transaction.outputs.push(TxOut {
                value: i64::from(self.number()),
                script_pub_key: self.script(),
            });
        }
        let mut psbt = PartiallySignedTransaction::new(&transaction, version);
        for (input, previous) in psbt.inputs.iter_mut().zip(previous) {
            input.non_witness_utxo = Some(Arc::new(previous));
            if version == PsbtVersion::V2 && self.rng.one_in(2) {
                input.time_locktime = Some(500_000_000 + self.number() / 8);
                input.height_locktime = Some(1 + self.number() / 16);
            }
        }
        psbt
    }

    fn fill(&mut self, psbt: &mut PartiallySignedTransaction) {
        for input in &mut psbt.inputs {
            self.fill_input(input);
            if self.rng.one_in(2) {
                input.non_witness_utxo = None;
            }
        }
        for output in &mut psbt.outputs {
            self.fill_output(output);
        }
        for xpub in self.xpubs.clone() {
            if self.rng.one_in(2) {
                let xpub = GlobalXpub::new(xpub).unwrap();
                // Origins that are the same at times.
                let origin = KeyOriginInfo {
                    fingerprint: [u8::try_from(self.rng.below(2)).unwrap(); 4],
                    path: vec![7; self.rng.below(2)],
                };
                psbt.xpubs.entry(origin).or_default().insert(xpub);
            }
        }
        psbt.unknown = self.unknown();
        psbt.proprietary = self.proprietary();
        if psbt.version() == PsbtVersion::V2 && self.rng.one_in(2) {
            psbt.tx_modifiable = Some(TxModifiable(self.rng.array::<1>()[0]));
        }
    }

    /// Two PSBTs for one transaction.
    pub fn pair(
        &mut self,
        version: PsbtVersion,
    ) -> (PartiallySignedTransaction, PartiallySignedTransaction) {
        let mut first = self.bare(version);
        let mut second = first.clone();
        self.fill(&mut first);
        self.fill(&mut second);
        (first, second)
    }

    /// A PSBT.
    pub fn psbt(&mut self, version: PsbtVersion) -> PartiallySignedTransaction {
        self.pair(version).0
    }
}
