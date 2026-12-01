//! Block hashes and txids.

use std::fmt;

use bitcoin_hashes::{HashEngine, sha256d};
use rbw_coreutil::{hex_str, is_hex, try_parse_hex};

/// Double SHA-256 of some pieces, one after the other.
pub(crate) fn sha256d(pieces: &[&[u8]]) -> [u8; 32] {
    let mut engine = sha256d::HashEngine::new();
    for piece in pieces {
        engine.input(piece);
    }
    engine.finalize().to_byte_array()
}

/// The 32 bytes of 64 hex digits, in the order they are written.
pub(crate) fn bytes_of_hex(text: &str) -> Option<[u8; 32]> {
    // `is_hex` first: the parser skips whitespace.
    if text.len() != 64 || !is_hex(text) {
        return None;
    }
    try_parse_hex(text)?.try_into().ok()
}

fn reversed(mut bytes: [u8; 32]) -> [u8; 32] {
    bytes.reverse();
    bytes
}

macro_rules! hash_type {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        ///
        /// Held as it is hashed and serialized; written and read as hex in reverse, as Core shows it
        /// (`core:src/uint256.cpp:10-18`). `Debug` shows nothing: which blocks, transactions and outputs a
        /// wallet asks about must not reach a log (`spec/04` CS-007).
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name([u8; 32]);

        impl $name {
            /// From the bytes as they are serialized.
            pub const fn from_bytes(bytes: [u8; 32]) -> Self {
                Self(bytes)
            }

            /// The bytes as they are serialized.
            pub const fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }

            /// Reads exactly 64 hex digits.
            pub fn from_hex(text: &str) -> Option<Self> {
                bytes_of_hex(text).map(|bytes| Self(reversed(bytes)))
            }

            /// 64 lowercase hex digits.
            pub fn to_hex(self) -> String {
                hex_str(&reversed(self.0))
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_tuple(stringify!($name)).finish_non_exhaustive()
            }
        }
    };
}

hash_type! {
    /// The hash of a block header.
    BlockHash
}

hash_type! {
    /// The id of a transaction: its hash without witnesses.
    Txid
}

/// An output of a transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OutPoint {
    /// The transaction.
    pub txid: Txid,
    /// Which of its outputs.
    pub vout: u32,
}

#[cfg(test)]
mod tests {
    use super::{BlockHash, OutPoint, Txid, sha256d};

    const GENESIS: &str = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206";

    #[test]
    fn hex_is_reversed_and_exactly_64_digits() {
        let hash = BlockHash::from_hex(GENESIS).unwrap();
        assert_eq!(hash.as_bytes()[0], 0x06);
        assert_eq!(hash.as_bytes()[31], 0x0f);
        assert_eq!(hash.to_hex(), GENESIS);
        assert_eq!(BlockHash::from_bytes(*hash.as_bytes()), hash);
        assert_eq!(
            BlockHash::from_hex(&GENESIS.to_uppercase())
                .unwrap()
                .to_hex(),
            GENESIS
        );
        for bad in [
            "",
            &GENESIS[1..],
            &format!("{GENESIS}00"),
            &format!(" {}", &GENESIS[1..]),
            &format!("{}  ", &GENESIS[2..]),
            &format!("g{}", &GENESIS[1..]),
        ] {
            assert!(BlockHash::from_hex(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn debug_shows_no_hash() {
        let txid = Txid::from_hex(GENESIS).unwrap();
        let shown = format!("{:?}", OutPoint { txid, vout: 1 });
        assert!(!shown.contains("0f91"), "{shown}");
        assert!(!shown.contains("06, "), "{shown}");
    }

    #[test]
    fn the_hash_does_not_depend_on_the_pieces() {
        assert_eq!(sha256d(&[b"ab", b"", b"c"]), sha256d(&[b"abc"]));
        // `printf abc | sha256sum -b | xxd -r -p | sha256sum`, also in rust-bitcoin's and Core's tests.
        assert_eq!(
            rbw_coreutil::hex_str(&sha256d(&[b"abc"])),
            "4f8b42c22dd3729b519ba6f68d2da7cc5b2d606d05daed5ad5128cc03e6c6358"
        );
    }
}
