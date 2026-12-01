//! The basic filter of a block (BIP158; `core:src/blockfilter.cpp`, `core:src/util/golombrice.h`, `core:src/crypto/siphash.cpp`):
//! a set of numbers made of the scripts that the block's outputs have and that its inputs spend.

use std::fmt;

use crate::hash::BlockHash;

/// `BASIC_FILTER_P` (`core:src/blockfilter.h:90`).
const P: u32 = 19;
/// `BASIC_FILTER_M`.
const M: u64 = 784_931;

/// `CSipHasher`: SipHash-2-4.
struct SipHash([u64; 4]);

impl SipHash {
    fn new(k0: u64, k1: u64) -> Self {
        Self([
            0x736f_6d65_7073_6575 ^ k0,
            0x646f_7261_6e64_6f6d ^ k1,
            0x6c79_6765_6e65_7261 ^ k0,
            0x7465_6462_7974_6573 ^ k1,
        ])
    }

    fn round(&mut self) {
        let [v0, v1, v2, v3] = &mut self.0;
        *v0 = v0.wrapping_add(*v1);
        *v1 = v1.rotate_left(13) ^ *v0;
        *v0 = v0.rotate_left(32);
        *v2 = v2.wrapping_add(*v3);
        *v3 = v3.rotate_left(16) ^ *v2;
        *v0 = v0.wrapping_add(*v3);
        *v3 = v3.rotate_left(21) ^ *v0;
        *v2 = v2.wrapping_add(*v1);
        *v1 = v1.rotate_left(17) ^ *v2;
        *v2 = v2.rotate_left(32);
    }

    fn compress(&mut self, word: u64) {
        self.0[3] ^= word;
        self.round();
        self.round();
        self.0[0] ^= word;
    }

    fn hash(mut self, data: &[u8]) -> u64 {
        let (words, rest) = data.as_chunks::<8>();
        for word in words {
            self.compress(u64::from_le_bytes(*word));
        }
        let mut last = [0; 8];
        for (to, from) in last.iter_mut().zip(rest) {
            *to = *from;
        }
        // The lowest byte of the length on top of what is left.
        let length = (data.len() as u64 & 0xff) << 56;
        self.compress(u64::from_le_bytes(last) | length);
        self.0[2] ^= 0xff;
        for _ in 0..4 {
            self.round();
        }
        self.0.iter().fold(0, |all, v| all ^ v)
    }
}

/// `BitStreamReader`: the highest bit of a byte comes first.
struct Bits<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Bits<'_> {
    fn bit(&mut self) -> Option<u64> {
        let byte = self.bytes.get(self.at / 8)?;
        let shift = 7 - self.at % 8;
        self.at = self.at.checked_add(1)?;
        Some(u64::from(byte >> shift & 1))
    }

    /// `GolombRiceDecode`.
    fn golomb_rice(&mut self) -> Option<u64> {
        let mut value = 0_u64;
        while self.bit()? == 1 {
            value = value.wrapping_add(1);
        }
        for _ in 0..P {
            value = value << 1 | self.bit()?;
        }
        Some(value)
    }
}

/// `ReadCompactSize` (`core:src/serialize.h:333-363`), and what is behind it.
fn compact_size(bytes: &[u8]) -> Option<(u64, &[u8])> {
    let (&first, rest) = bytes.split_first()?;
    let (len, least) = match first {
        253 => (2, 253),
        254 => (4, 0x1_0000),
        255 => (8, 0x1_0000_0000),
        small => return Some((u64::from(small), rest)),
    };
    let (number, rest) = rest.split_at_checked(len)?;
    let number = number
        .iter()
        .rev()
        .fold(0, |all, byte| all << 8 | u64::from(*byte));
    (number >= least && number <= 0x0200_0000).then_some((number, rest))
}

/// A basic filter. `Debug` shows how long it is.
#[derive(Clone, PartialEq, Eq)]
pub struct BasicFilter {
    bytes: Vec<u8>,
    block: BlockHash,
}

impl fmt::Debug for BasicFilter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BasicFilter")
            .field("len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

impl BasicFilter {
    /// The filter of a block as it is serialized. `None` when the bytes are no filter.
    pub fn checked(bytes: Vec<u8>, block: &BlockHash) -> Option<Self> {
        let (count, rest) = compact_size(&bytes)?;
        let mut bits = Bits { bytes: rest, at: 0 };
        for _ in 0..count {
            bits.golomb_rice()?;
        }
        let whole = bits.at.div_ceil(8) == rest.len();
        whole.then_some(Self {
            block: *block,
            bytes,
        })
    }

    /// The filter of a block with these scripts. The scripts of `BasicFilterElements` are the caller's to choose.
    pub fn of_scripts<'a>(scripts: impl IntoIterator<Item = &'a [u8]>, block: &BlockHash) -> Self {
        let mut scripts: Vec<&[u8]> = scripts.into_iter().collect();
        scripts.sort_unstable();
        scripts.dedup();
        let mut filter = Self {
            bytes: Vec::new(),
            block: *block,
        };
        let count = scripts.len() as u64;
        match count {
            0..=252 => filter.bytes.push(count as u8),
            253..=0xffff => {
                filter.bytes.push(253);
                filter
                    .bytes
                    .extend_from_slice(&(count as u16).to_le_bytes());
            }
            _ => {
                filter.bytes.push(254);
                filter
                    .bytes
                    .extend_from_slice(&(count as u32).to_le_bytes());
            }
        }
        let mut used = 0_u32;
        let mut put = |bit: u64| {
            if used == 0 {
                filter.bytes.push(0);
            }
            if let Some(last) = filter.bytes.last_mut() {
                *last |= (bit as u8 & 1) << (7 - used);
            }
            used = (used + 1) % 8;
        };
        let mut last = 0_u64;
        for value in hashes(scripts, block, count) {
            let delta = value.wrapping_sub(last);
            for _ in 0..delta >> P {
                put(1);
            }
            put(0);
            for shift in (0..P).rev() {
                put(delta >> shift);
            }
            last = value;
        }
        filter
    }

    /// The filter as it is serialized.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// `MatchAny`: whether one of the scripts may be in the block.
    pub fn match_any<'a>(&self, scripts: impl IntoIterator<Item = &'a [u8]>) -> bool {
        let Some((count, rest)) = compact_size(&self.bytes) else {
            return false;
        };
        let mut wanted = hashes(scripts, &self.block, count).into_iter().peekable();
        let mut bits = Bits { bytes: rest, at: 0 };
        let mut value = 0_u64;
        for _ in 0..count {
            let Some(delta) = bits.golomb_rice() else {
                return false;
            };
            value = value.wrapping_add(delta);
            while wanted.next_if(|hash| *hash < value).is_some() {}
            match wanted.peek() {
                None => return false,
                Some(hash) if *hash == value => return true,
                Some(_) => {}
            }
        }
        false
    }
}

/// `BuildHashedSet`.
fn hashes<'a>(
    scripts: impl IntoIterator<Item = &'a [u8]>,
    block: &BlockHash,
    count: u64,
) -> Vec<u64> {
    let key = |at: usize| {
        let bytes = block.as_bytes().get(at..at + 8);
        u64::from_le_bytes(bytes.and_then(|b| b.try_into().ok()).unwrap_or_default())
    };
    let (k0, k1) = (key(0), key(8));
    let range = u128::from(count.wrapping_mul(M));
    let mut out: Vec<u64> = scripts
        .into_iter()
        .map(|script| {
            let hash = SipHash::new(k0, k1).hash(script);
            // `FastRange64`.
            ((u128::from(hash) * range) >> 64) as u64
        })
        .collect();
    out.sort_unstable();
    out
}

#[cfg(test)]
mod tests {
    use rbw_coreutil::try_parse_hex;
    use rbw_json::Value;

    use super::{BasicFilter, SipHash};
    use crate::block::RawBlock;
    use crate::hash::BlockHash;

    /// `siphash` of `core:src/test/hash_tests.cpp`, the vectors of the reference implementation.
    #[test]
    fn siphash() {
        let keyed = || SipHash::new(0x0706_0504_0302_0100, 0x0f0e_0d0c_0b0a_0908);
        let data: Vec<u8> = (0..32).collect();
        for (len, expected) in [
            (0, 0x726f_db47_dd0e_0e31_u64),
            (1, 0x74f8_39c5_93dc_67fd),
            (8, 0x93f5_f579_9a93_2462),
            (16, 0x3f2a_cc7f_57c2_9bdb),
            (18, 0x4bc1_b3f0_968d_d39c),
            (27, 0x2f2e_6163_076b_cfad),
            (32, 0x7127_512f_72f2_7cce),
        ] {
            assert_eq!(keyed().hash(&data[..len]), expected, "{len}");
        }
    }

    /// `gcsfilter_test` and `blockfilter_basic_test` of `core:src/test/blockfilter_tests.cpp`, with the parameters of basic filters.
    #[test]
    fn what_is_in_it_and_what_is_not() {
        let element = |at: usize, value: u8| {
            let mut element = [0_u8; 32];
            element[at] = value;
            element
        };
        let included: Vec<_> = (0..100).map(|i| element(0, i)).collect();
        let excluded: Vec<_> = (1..100).map(|i| element(1, i)).collect();
        let block = BlockHash::from_bytes([7; 32]);
        let filter = BasicFilter::of_scripts(included.iter().map(|e| &e[..]), &block);
        assert!(!filter.match_any(excluded.iter().map(|e| &e[..])));
        assert!(!filter.match_any([]));
        for one in &included {
            assert!(filter.match_any([&one[..]]));
            assert!(filter.match_any(excluded.iter().map(|e| &e[..]).chain([&one[..]])));
        }
        let again = BasicFilter::checked(filter.bytes().to_vec(), &block);
        assert_eq!(again, Some(filter));
        let empty = BasicFilter::of_scripts([], &block);
        assert_eq!(empty.bytes(), [0]);
        assert!(!empty.match_any([&included[0][..]]));
    }

    /// `blockfilters_json_test` of `core:src/test/blockfilter_tests.cpp`. What makes a chain of filters is not here.
    #[test]
    fn blockfilters_json() {
        let json = include_bytes!("../tests/data/core-32.1/test-data/blockfilters.json");
        let json = Value::read(json).unwrap();
        let mut seen = 0;
        for row in json.values().iter().filter(|row| row.values().len() > 1) {
            let text = |at: usize| row.values()[at].get_str().unwrap();
            let hash = BlockHash::from_hex(text(1)).unwrap();
            let block = RawBlock::checked(try_parse_hex(text(2)).unwrap(), &hash).unwrap();
            let transactions = block.transactions().unwrap();
            let spent: Vec<Vec<u8>> = row.values()[3]
                .values()
                .iter()
                .map(|script| try_parse_hex(script.get_str().unwrap()).unwrap())
                .collect();
            // `BasicFilterElements`; 0x6a is `OP_RETURN`.
            let scripts: Vec<&[u8]> = transactions
                .iter()
                .flat_map(|tx| &tx.outputs)
                .map(|output| output.script)
                .filter(|script| script.first().is_some_and(|op| *op != 0x6a))
                .chain(spent.iter().map(Vec::as_slice).filter(|s| !s.is_empty()))
                .collect();
            let bytes = try_parse_hex(text(5)).unwrap();
            let filter = BasicFilter::of_scripts(scripts.iter().copied(), &hash);
            assert_eq!(filter.bytes(), bytes, "{}", text(1));
            let filter = BasicFilter::checked(bytes, &hash).unwrap();
            for script in &scripts {
                assert!(filter.match_any([*script]));
            }
            assert!(!filter.match_any([&b"not in any of them"[..]]));
            seen += 1;
        }
        assert_eq!(seen, 10);
    }

    #[test]
    fn what_is_no_filter() {
        let block = BlockHash::from_bytes([1; 32]);
        let scripts: [&[u8]; 3] = [b"one", b"two", b"three"];
        let good = BasicFilter::of_scripts(scripts, &block).bytes().to_vec();
        let no = |bytes: Vec<u8>| assert_eq!(BasicFilter::checked(bytes, &block), None);
        no(Vec::new());
        no(good[..good.len() - 1].to_vec());
        no([&good[..], b"\0"].concat());
        // More elements than there are, a long form of a short number, and more than anything may have.
        no([&[4], &good[1..]].concat());
        no([&[253, 3, 0], &good[1..]].concat());
        no(vec![255, 0, 0, 0, 0, 1, 0, 0, 0]);
        no(vec![254, 255, 255, 255, 255]);
        assert!(BasicFilter::checked(good, &block).is_some());
        let shown = format!("{:?}", BasicFilter::of_scripts(scripts, &block));
        assert!(shown.starts_with("BasicFilter { len: "), "{shown}");
    }
}
