//! Seeded pseudo-random inputs, and the conversions of our types into rust-bitcoin's.
//!
//! Every case has its own generator, made from the seed, the area's name and the case number, so that a case does not
//! depend on the cases before it.

use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::{All, Secp256k1};
use rbw_keys::{Key, OutPoint, Script, Transaction, TxIn, TxOut, Txid};

/// What every case shares.
pub struct Ctx {
    pub seed: u64,
    pub secp: Secp256k1<All>,
    negative_control: bool,
}

impl Ctx {
    pub fn new(seed: u64, negative_control: bool) -> Self {
        Self {
            seed,
            secp: Secp256k1::new(),
            negative_control,
        }
    }

    /// The generator of one case.
    pub fn rng(&self, area: &str, case: u64) -> Rng {
        let mut state = self.seed ^ 0x6a09_e667_f3bc_c908;
        for byte in area.bytes() {
            state = (state ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3);
        }
        let mut rng = Rng(state ^ case.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        rng.next_u64();
        rng
    }

    /// Whether this comparison is the one the negative control spoils: the first of the first case of the first area.
    pub fn spoil(&self, area: &str, case: u64) -> bool {
        self.negative_control && area == "tx" && case == 0
    }
}

/// SplitMix64: small, fast and the same everywhere.
pub struct Rng(u64);

impl Rng {
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    pub fn u8(&mut self) -> u8 {
        (self.next_u64() >> 56) as u8
    }

    /// A number in `0..n`, 0 for an empty range.
    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next_u64() % n as u64) as usize
        }
    }

    /// A number in `lo..=hi`.
    pub fn range(&mut self, lo: usize, hi: usize) -> usize {
        lo + self.below(hi - lo + 1)
    }

    /// True `num` times in `den`.
    pub fn chance(&mut self, num: u64, den: u64) -> bool {
        self.next_u64() % den < num
    }

    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(n);
        while out.len() < n {
            let word = self.next_u64().to_le_bytes();
            let take = (n - out.len()).min(8);
            out.extend_from_slice(&word[..take]);
        }
        out
    }

    pub fn array<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0; N];
        out.copy_from_slice(&self.bytes(N));
        out
    }

    pub fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len())]
    }

    /// A 32-bit number, often one at an edge.
    pub fn edgy_u32(&mut self) -> u32 {
        match self.below(6) {
            0 => self.pick(&[
                0,
                1,
                2,
                0x7fff_ffff,
                0x8000_0000,
                0xffff_fffe,
                0xffff_ffff,
                499_999_999,
                500_000_000,
            ]),
            1 => self.u32() & 0xff,
            _ => self.u32(),
        }
    }

    /// An amount, often one at an edge.
    pub fn amount(&mut self) -> i64 {
        match self.below(5) {
            0 => self.pick(&[
                0,
                1,
                -1,
                546,
                2_100_000_000_000_000,
                2_100_000_000_000_001,
                i64::MAX,
                i64::MIN,
            ]),
            1 => self.next_u64() as i64,
            _ => (self.next_u64() % 2_100_000_000_000_000) as i64,
        }
    }

    /// A length, mostly short, sometimes at a `CompactSize` boundary.
    pub fn length(&mut self, short: usize) -> usize {
        match self.below(40) {
            0 => self.pick(&[252, 253, 254, 255, 256, 520, 521]),
            1 => self.range(0, 2000),
            2..=10 => 0,
            _ => self.range(0, short),
        }
    }

    /// A private key: random bytes that are a valid key, and whether its public key is compressed.
    pub fn key(&mut self, compressed: bool) -> Key {
        loop {
            if let Some(key) = Key::from_slice(&self.bytes(32), compressed) {
                return key;
            }
        }
    }

    /// A script made of opcodes and pushes, so that it can be read to its end. `separators` puts `OP_CODESEPARATOR`s
    /// in.
    pub fn script(&mut self, max_ops: usize, separators: bool) -> Vec<u8> {
        let mut out = Vec::new();
        for _ in 0..self.range(0, max_ops) {
            match self.below(10) {
                0..=2 => {
                    let n = self.range(1, 75);
                    out.push(n as u8);
                    out.extend(self.bytes(n));
                }
                3 => {
                    let n = self.range(0, 300);
                    out.push(0x4c);
                    out.push(n.min(255) as u8);
                    out.extend(self.bytes(n.min(255)));
                }
                4 => {
                    let n = self.range(0, 600);
                    out.push(0x4d);
                    out.extend_from_slice(&(n as u16).to_le_bytes());
                    out.extend(self.bytes(n));
                }
                5 if self.chance(1, 8) => {
                    let n = self.range(0, 40);
                    out.push(0x4e);
                    out.extend_from_slice(&(n as u32).to_le_bytes());
                    out.extend(self.bytes(n));
                }
                6 if separators => out.push(0xab),
                _ => {
                    // Any opcode that pushes nothing: 0x00 and 0x4f to 0xff.
                    let op = self.u8();
                    out.push(if (1..=0x4e).contains(&op) { 0x00 } else { op });
                }
            }
        }
        out
    }

    /// A script of any bytes, which may end inside a push.
    pub fn raw_script(&mut self) -> Vec<u8> {
        let n = self.length(80);
        self.bytes(n)
    }

    /// A witness stack, possibly empty, possibly of one empty element.
    pub fn witness(&mut self) -> Vec<Vec<u8>> {
        match self.below(6) {
            0..=2 => Vec::new(),
            3 => vec![Vec::new()],
            _ => {
                let n = if self.chance(1, 50) {
                    self.pick(&[252, 253, 254])
                } else {
                    self.range(1, 5)
                };
                (0..n)
                    .map(|_| {
                        let len = self.length(80);
                        self.bytes(len)
                    })
                    .collect()
            }
        }
    }

    /// A transaction. `inputs` and `outputs` are the ranges of their counts; `witness` allows witnesses.
    pub fn transaction(
        &mut self,
        inputs: (usize, usize),
        outputs: (usize, usize),
        witness: bool,
    ) -> Transaction {
        let n_in = if self.chance(1, 60) {
            self.pick(&[252, 253, 254, 256]).max(inputs.0)
        } else {
            self.range(inputs.0, inputs.1)
        };
        let n_out = if self.chance(1, 60) {
            self.pick(&[252, 253, 254, 256])
        } else {
            self.range(outputs.0, outputs.1)
        };
        Transaction {
            version: if self.chance(1, 2) {
                self.pick(&[1, 2, 3])
            } else {
                self.edgy_u32()
            },
            inputs: (0..n_in)
                .map(|_| TxIn {
                    prevout: OutPoint {
                        txid: Txid(self.array()),
                        index: self.edgy_u32(),
                    },
                    script_sig: Script::from(self.raw_script()),
                    sequence: self.edgy_u32(),
                    witness: if witness { self.witness() } else { Vec::new() },
                })
                .collect(),
            outputs: (0..n_out).map(|_| self.tx_out()).collect(),
            lock_time: self.edgy_u32(),
        }
    }

    pub fn tx_out(&mut self) -> TxOut {
        TxOut {
            value: self.amount(),
            script_pub_key: Script::from(self.raw_script()),
        }
    }
}

/// rust-bitcoin's form of one of our transactions, field by field.
pub fn rb_tx(tx: &Transaction) -> bitcoin::Transaction {
    bitcoin::Transaction {
        version: bitcoin::transaction::Version(tx.version as i32),
        lock_time: bitcoin::absolute::LockTime::from_consensus(tx.lock_time),
        input: tx
            .inputs
            .iter()
            .map(|input| bitcoin::TxIn {
                previous_output: bitcoin::OutPoint {
                    txid: bitcoin::Txid::from_byte_array(input.prevout.txid.0),
                    vout: input.prevout.index,
                },
                script_sig: bitcoin::ScriptBuf::from_bytes(input.script_sig.as_bytes().to_vec()),
                sequence: bitcoin::Sequence(input.sequence),
                witness: bitcoin::Witness::from_slice(&input.witness),
            })
            .collect(),
        output: tx.outputs.iter().map(rb_tx_out).collect(),
    }
}

pub fn rb_tx_out(output: &TxOut) -> bitcoin::TxOut {
    bitcoin::TxOut {
        value: bitcoin::Amount::from_sat(output.value as u64),
        script_pubkey: bitcoin::ScriptBuf::from_bytes(output.script_pub_key.as_bytes().to_vec()),
    }
}

/// Our form of one of rust-bitcoin's transactions, field by field.
pub fn our_tx(tx: &bitcoin::Transaction) -> Transaction {
    Transaction {
        version: tx.version.0 as u32,
        inputs: tx
            .input
            .iter()
            .map(|input| TxIn {
                prevout: OutPoint {
                    txid: Txid(input.previous_output.txid.to_byte_array()),
                    index: input.previous_output.vout,
                },
                script_sig: Script::from(input.script_sig.as_bytes().to_vec()),
                sequence: input.sequence.0,
                witness: input.witness.to_vec(),
            })
            .collect(),
        outputs: tx
            .output
            .iter()
            .map(|output| TxOut {
                value: output.value.to_sat() as i64,
                script_pub_key: Script::from(output.script_pubkey.as_bytes().to_vec()),
            })
            .collect(),
        lock_time: tx.lock_time.to_consensus_u32(),
    }
}
