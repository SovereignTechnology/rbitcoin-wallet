//! The chain a wallet file belongs to: its message start bytes.

use bitcoin_hashes::{HashEngine, sha256d};

/// The four message start bytes of a chain (`spec/05` section 2.4). They are the `application_id` of a wallet file, big-endian,
/// and so bytes 68 to 71 of the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageStart(pub [u8; 4]);

impl MessageStart {
    /// The main chain (`core:src/kernel/chainparams.cpp:149-152`).
    pub const MAIN: Self = Self([0xf9, 0xbe, 0xb4, 0xd9]);
    /// The third test network (`core:src/kernel/chainparams.cpp:274-277`).
    pub const TESTNET3: Self = Self([0x0b, 0x11, 0x09, 0x07]);
    /// The fourth test network (`core:src/kernel/chainparams.cpp:381-384`).
    pub const TESTNET4: Self = Self([0x1c, 0x16, 0x3f, 0x28]);
    /// Regtest (`core:src/kernel/chainparams.cpp:620-623`).
    pub const REGTEST: Self = Self([0xfa, 0xbf, 0xb5, 0xda]);

    /// A signet, from its challenge script: the first bytes of the double SHA-256 of the serialized script
    /// (`core:src/kernel/chainparams.cpp:529-533`).
    pub fn signet(challenge: &[u8]) -> Self {
        let mut engine = sha256d::HashEngine::new();
        engine.input(&compact_size(challenge.len()));
        engine.input(challenge);
        let [a, b, c, d, ..] = engine.finalize().to_byte_array();
        Self([a, b, c, d])
    }

    /// The `application_id` (`ReadBE32`, `core:src/wallet/sqlite.cpp:199`).
    pub fn application_id(self) -> u32 {
        u32::from_be_bytes(self.0)
    }
}

/// `WriteCompactSize` (`core:src/serialize.h:297-315`).
fn compact_size(len: usize) -> Vec<u8> {
    let bytes = len.to_le_bytes();
    let (mark, count) = match len {
        0..=252 => return bytes[..1].to_vec(),
        253..=0xffff => (253, 2),
        0x1_0000..=0xffff_ffff => (254, 4),
        _ => (255, bytes.len()),
    };
    let mut out = vec![mark];
    out.extend_from_slice(&bytes[..count]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn application_ids_are_those_of_the_spec() {
        for (start, unsigned, signed) in [
            (MessageStart::MAIN, 4_190_024_921_u32, -104_942_375_i32),
            (MessageStart::TESTNET3, 185_665_799, 185_665_799),
            (MessageStart::TESTNET4, 471_220_008, 471_220_008),
            (MessageStart::REGTEST, 4_206_867_930, -88_099_366),
        ] {
            assert_eq!(start.application_id(), unsigned);
            assert_eq!(start.application_id().cast_signed(), signed);
        }
    }

    /// The default signet's challenge (`core:src/kernel/chainparams.cpp:470`) and the message start the functional
    /// tests use for it (`core:test/functional/test_framework/messages.py:95`).
    #[test]
    fn the_default_signet() {
        let hex = "512103ad5e0edad18cb1f0fc0d28a3d4f1f3e445640337489abb10404f2d1e086be430210359ef5021964fe22d6f8e05b2463c9540ce96883fe3b278760f048f5189f2e6c452ae";
        let challenge: Vec<u8> = (0..hex.len() / 2)
            .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex"))
            .collect();
        assert_eq!(
            MessageStart::signet(&challenge),
            MessageStart([0x0a, 0x03, 0xcf, 0x40])
        );
    }
    #[test]
    fn sizes() {
        for (len, bytes) in [
            (0, &[0][..]),
            (252, &[252]),
            (253, &[253, 253, 0]),
            (0xffff, &[253, 0xff, 0xff]),
            (0x1_0000, &[254, 0, 0, 1, 0]),
        ] {
            assert_eq!(compact_size(len), bytes);
        }
    }
}
