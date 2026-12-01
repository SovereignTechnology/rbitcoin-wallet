//! Core's random numbers from a seed: `FastRandomContext` and the functions it has from `RandomMixin`
//! (`core:src/random.h`).

use std::fmt;

use crate::chacha20::{ChaCha20, KEY_LENGTH};

/// `FastRandomContext` (`core:src/random.h:385-414`): a stream of random numbers that its 32-byte seed decides.
///
/// Core's default constructor takes the seed from the operating system at the first use. Here the caller passes it. As
/// in Core there is no copy: two contexts with the same numbers are a mistake outside a test.
pub struct FastRandomContext {
    rng: ChaCha20,
    /// Bits of a 64-bit number that were not asked for yet, the next one lowest.
    bitbuf: u64,
    /// How many: 63 at most.
    bitbuf_size: u32,
}

impl FastRandomContext {
    /// `FastRandomContext(const uint256&)` (`core:src/random.cpp:632`). The bytes are the ones in memory, so the reverse
    /// of the text of a `uint256`.
    pub fn new(seed: &[u8; KEY_LENGTH]) -> Self {
        Self {
            rng: ChaCha20::new(seed),
            bitbuf: 0,
            bitbuf_size: 0,
        }
    }

    /// `FastRandomContext(true)` (`core:src/random.cpp:689`): the stream of a key of zeros. For tests.
    pub fn deterministic() -> Self {
        Self::new(&[0; KEY_LENGTH])
    }

    /// `Reseed` (`core:src/random.cpp:634-639`).
    pub fn reseed(&mut self, seed: &[u8; KEY_LENGTH]) {
        *self = Self::new(seed);
    }

    /// `rand64` (`core:src/random.h:404-410`).
    pub fn rand64(&mut self) -> u64 {
        let mut bytes = [0; 8];
        self.rng.keystream(&mut bytes);
        u64::from_le_bytes(bytes)
    }

    /// `randbits` (`core:src/random.h:204-226`): a number of that many bits, 64 at most.
    pub fn randbits(&mut self, bits: u32) -> u64 {
        if bits >= 64 {
            return self.rand64();
        }
        let number;
        if bits <= self.bitbuf_size {
            number = self.bitbuf;
            self.bitbuf >>= bits;
            self.bitbuf_size -= bits;
        } else {
            let fresh = self.rand64();
            number = (fresh << self.bitbuf_size) | self.bitbuf;
            // The difference is at least 1 and at most 63.
            self.bitbuf = fresh >> (bits - self.bitbuf_size);
            self.bitbuf_size = 64 + self.bitbuf_size - bits;
        }
        number & ((1 << bits) - 1)
    }

    /// `randrange` (`core:src/random.h:254-264`): a number below `range`. Core requires a range above zero (`Assume`);
    /// zero gives any 64-bit number, there and here.
    pub fn randrange(&mut self, range: u64) -> u64 {
        let maxval = range.wrapping_sub(1);
        let bits = u64::BITS - maxval.leading_zeros();
        loop {
            let number = self.randbits(bits);
            if number <= maxval {
                return number;
            }
        }
    }

    /// `rand32` (`core:src/random.h:314`).
    pub fn rand32(&mut self) -> u32 {
        // 32 bits fit.
        self.randbits(32) as u32
    }

    /// `randbool` (`core:src/random.h:325`).
    pub fn randbool(&mut self) -> bool {
        self.randbits(1) != 0
    }

    /// `fillrand` (`core:src/random.cpp:626-630`). The bytes are the next of the stream; bits kept by
    /// [`FastRandomContext::randbits`] stay for later.
    pub fn fillrand(&mut self, out: &mut [u8]) {
        self.rng.keystream(out);
    }

    /// `rand256` (`core:src/random.h:317-322`).
    pub fn rand256(&mut self) -> [u8; 32] {
        let mut bytes = [0; 32];
        self.fillrand(&mut bytes);
        bytes
    }

    /// `randbytes` (`core:src/random.h:296-302`).
    pub fn randbytes(&mut self, len: usize) -> Vec<u8> {
        let mut bytes = vec![0; len];
        self.fillrand(&mut bytes);
        bytes
    }
}

impl fmt::Debug for FastRandomContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FastRandomContext(<redacted>)")
    }
}
