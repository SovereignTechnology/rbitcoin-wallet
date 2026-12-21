//! What the tests share.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use rbw_keys::SecretBytes;
use rbw_keys::bip32::{ExtKey, ExtPubKey};
use rbw_keys::hash::sha256;
use rbw_keys::key::Key;
use rbw_keys::transaction::{OutPoint, Transaction, TxIn, TxOut, Txid};

use crate::flags::WalletFlags;
use crate::load::{DescriptorCheck, DescriptorError, LoadOptions, LoadedDescriptor};
use crate::log::{Log, LogLine};
use crate::network::MessageStart;
use crate::rails::Rails;
use crate::records::{
    DescriptorId, DescriptorKey, ExtKeyValue, Locator, MasterKey, OutputType, Record,
    WalletDescriptor,
};
use crate::sqlite::Settings;
use crate::wallet_tx::{BlockHash, TxState, WalletTx};

/// A directory of its own that is removed at the end. It is under `/tmp` by name: `std::env::temp_dir` reads `TMPDIR`,
/// and the product's sources read no environment variable outside the allow-list (spec/07 LA-140). In a guest whose
/// whole disk is shared, `/tmp` is virtiofs too, so `rails` allows a network filesystem; the filesystem rule has tests
/// of its own.
pub(crate) struct TempDir(PathBuf);

impl TempDir {
    pub(crate) fn new(name: &str) -> Self {
        static COUNT: AtomicU64 = AtomicU64::new(0);
        let path = PathBuf::from(format!(
            "/tmp/rbw-walletdb-{}-{}-{name}",
            std::process::id(),
            COUNT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).expect("temp dir");
        Self(std::fs::canonicalize(path).expect("temp dir"))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A log that keeps its lines.
#[derive(Clone, Default)]
pub(crate) struct Lines(Arc<Mutex<Vec<LogLine>>>);

impl Lines {
    pub(crate) fn log(&self) -> Log {
        let lines = self.0.clone();
        Log::new(move |line| lines.lock().expect("lines").push(line))
    }

    /// The lines' texts since the last time.
    pub(crate) fn take(&self) -> Vec<String> {
        self.take_lines().into_iter().map(|l| l.text).collect()
    }

    pub(crate) fn take_lines(&self) -> Vec<LogLine> {
        std::mem::take(&mut *self.0.lock().expect("lines"))
    }
}

/// Settings for regtest, whose lines go to `lines`.
pub(crate) fn settings(lines: &Lines) -> Settings {
    Settings {
        network: MessageStart::REGTEST,
        client_name: "Bitcoin Core".to_owned(),
        log: lines.log(),
    }
}

/// A generator whose numbers are the same in every run (xorshift64*).
pub(crate) struct Random(u64);

impl Random {
    pub(crate) fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    pub(crate) fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// A number below `n`.
    pub(crate) fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }

    pub(crate) fn bytes(&mut self, len: u64) -> Vec<u8> {
        (0..len).map(|_| self.next().to_le_bytes()[7]).collect()
    }

    pub(crate) fn array<const N: usize>(&mut self) -> [u8; N] {
        std::array::from_fn(|_| self.next().to_le_bytes()[7])
    }
}

/// A private key nobody uses, the same in every run.
pub(crate) fn key(n: u8) -> Key {
    Key::from_slice(&sha256(&[b'k', n]), true).expect("key")
}

/// An extended public key nobody uses.
pub(crate) fn xpub(n: u8) -> ExtPubKey {
    ExtKey::from_seed(&[n; 16]).expect("seed").neuter()
}

/// The raw results of the probes of Core 32.1.
pub(crate) fn probes() -> rbw_json::Value {
    let text = include_str!("../../../conformance/probes/core-32.1/results/results.json");
    rbw_json::Value::read(text).expect("results.json")
}

pub(crate) fn secret(bytes: &[u8]) -> SecretBytes {
    SecretBytes::new(bytes.to_vec())
}

/// A descriptor record. The text is not one a parser would take.
pub(crate) fn descriptor(text: &str) -> WalletDescriptor {
    WalletDescriptor {
        descriptor: secret(text.as_bytes()),
        creation_time: 1_700_000_000,
        next_index: 3,
        range_start: 0,
        range_end: 1000,
    }
}

pub(crate) fn master_key() -> MasterKey {
    MasterKey {
        crypted_key: secret(&[0xc7; 48]),
        salt: vec![0x5a; 8],
        derivation_method: 0,
        derive_iterations: 25_000,
        other_derivation_parameters: Vec::new(),
    }
}

/// A transaction with a witness, or without.
pub(crate) fn transaction(random: &mut Random, with_witness: bool) -> Transaction {
    let inputs = (0..=random.below(3))
        .map(|_| TxIn {
            prevout: OutPoint {
                txid: Txid(random.array()),
                index: u32::from_le_bytes(random.array()),
            },
            script_sig: {
                let len = random.below(40);
                random.bytes(len).into()
            },
            sequence: u32::from_le_bytes(random.array()),
            witness: if with_witness {
                vec![random.bytes(71), random.bytes(33)]
            } else {
                Vec::new()
            },
        })
        .collect();
    let outputs = (0..=random.below(3))
        .map(|_| TxOut {
            value: i64::from_le_bytes(random.array()),
            script_pub_key: random.bytes(22).into(),
        })
        .collect();
    Transaction {
        version: 2,
        inputs,
        outputs,
        lock_time: u32::from_le_bytes(random.array()),
    }
}

/// A wallet transaction with every field set.
pub(crate) fn wallet_tx(random: &mut Random) -> WalletTx {
    let state = match random.below(5) {
        0 => TxState::Inactive { abandoned: false },
        1 => TxState::Inactive { abandoned: true },
        2 => TxState::Confirmed {
            block: BlockHash(random.array()),
            height: -1,
            position: 7,
        },
        3 => TxState::BlockConflicted {
            block: BlockHash(random.array()),
            height: -1,
        },
        _ => TxState::Unrecognized {
            block: BlockHash::ZERO,
            index: -5,
        },
    };
    let mut tx = WalletTx::new(transaction(random, true), state);
    tx.from = Some(b"from".to_vec());
    tx.message = Some(random.bytes(5));
    tx.comment = Some(b"comment".to_vec());
    tx.comment_to = Some(Vec::new());
    tx.replaces = Some(Txid(random.array()));
    tx.replaced_by = Some(Txid(random.array()));
    tx.messages = vec![b"one".to_vec(), b"two".to_vec()];
    tx.payment_requests = vec![random.bytes(20)];
    tx.order_pos = i64::from_le_bytes(random.array());
    tx.time_received = u32::from_le_bytes(random.array());
    tx.time_smart = u32::from_le_bytes(random.array()) | 1;
    tx
}

/// A record of every type that is read.
pub(crate) fn records(random: &mut Random) -> Vec<Record> {
    let id = DescriptorId(random.array());
    let plain = key(1);
    let pub_key = plain.pub_key();
    let address = || secret(b"bcrt1qnobody");
    let locator = Locator(
        (0..random.below(20))
            .map(|_| BlockHash(random.array()))
            .collect(),
    );
    vec![
        Record::WalletDescriptor {
            id,
            value: descriptor("wpkh(nothing/*)"),
        },
        Record::DescriptorCache {
            id,
            key_index: 1,
            derivation_index: None,
            xpub: ExtKeyValue(xpub(1)),
        },
        Record::DescriptorCache {
            id,
            key_index: 2,
            derivation_index: Some(u32::from_le_bytes(random.array())),
            xpub: ExtKeyValue(xpub(2)),
        },
        Record::DescriptorLastHardened {
            id,
            key_index: 3,
            xpub: ExtKeyValue(xpub(3)),
        },
        Record::DescriptorKey {
            id,
            pub_key,
            value: DescriptorKey::new(&pub_key, &plain),
        },
        Record::DescriptorCryptedKey {
            id,
            pub_key,
            secret: SecretBytes::new(random.bytes(48)),
        },
        Record::ActiveSpk {
            internal: false,
            output_type: OutputType::Bech32m,
            id,
        },
        Record::ActiveSpk {
            internal: true,
            output_type: OutputType::Legacy,
            id,
        },
        Record::MasterKey {
            id: u32::from_le_bytes(random.array()),
            value: master_key(),
        },
        Record::Tx(Box::new(wallet_tx(random))),
        Record::WtxVariant(transaction(random, true)),
        Record::WtxVariant(transaction(random, false)),
        Record::Name {
            address: address(),
            label: SecretBytes::new(random.bytes(300)),
        },
        Record::Purpose {
            address: address(),
            purpose: secret(b"receive"),
        },
        Record::DestData {
            address: address(),
            key: secret(b"rr1"),
            value: SecretBytes::new(random.bytes(80)),
        },
        Record::LockedUtxo(OutPoint {
            txid: Txid(random.array()),
            index: 1,
        }),
        Record::OrderPosNext(i64::from_le_bytes(random.array())),
        Record::Flags(WalletFlags::new(WalletFlags::KNOWN).expect("known")),
        Record::Version(320_100),
        Record::BestBlock(Locator::default()),
        Record::BestBlockNoMerkle(locator),
    ]
}

/// Stands in for the engine's descriptors. A text is ranged when it has a `*`.
pub(crate) struct Check;

impl DescriptorCheck for Check {
    fn parse(&self, descriptor: &[u8]) -> Result<bool, DescriptorError> {
        match descriptor {
            b"bad" => Err(DescriptorError::Invalid("not a descriptor".to_owned())),
            b"two" => Err(DescriptorError::Multipath),
            text => Ok(text.contains(&b'*')),
        }
    }

    fn load(&self, _: &DescriptorId, descriptor: &LoadedDescriptor) -> Result<(), String> {
        if descriptor.value.descriptor.expose() == b"unexpandable" {
            return Err("DescriptorScriptPubKeyMan::Load: Unable to expand".to_owned());
        }
        Ok(())
    }
}

pub(crate) fn load_options() -> LoadOptions {
    LoadOptions {
        wallet_name: "w".to_owned(),
        external_signer: false,
    }
}

/// Rails whose copies go into `dir`.
pub(crate) fn rails(dir: &TempDir) -> Rails {
    Rails {
        wallet_name: "w".to_owned(),
        copies_dir: dir.path().join("rbw-wallet-copies"),
        state_dir: dir.path().join("rbw-wallet-state"),
        version: "0.0.1".to_owned(),
        // In a guest whose whole disk is shared, /tmp is FUSE too. The rule has tests of its own.
        allow_network_fs: true,
        force_journal: false,
    }
}
