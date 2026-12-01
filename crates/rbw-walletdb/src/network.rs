//! The chain a wallet file belongs to: its message start bytes.

use rbw_keys::hash::hash256;
use rbw_keys::serialize::write_bytes;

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
        let mut bytes = Vec::new();
        write_bytes(&mut bytes, challenge);
        let [a, b, c, d, ..] = hash256(&bytes);
        Self([a, b, c, d])
    }

    /// The `application_id` (`ReadBE32`, `core:src/wallet/sqlite.cpp:199`).
    pub fn application_id(self) -> u32 {
        u32::from_be_bytes(self.0)
    }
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
        let challenge = rbw_coreutil::try_parse_hex(
            "512103ad5e0edad18cb1f0fc0d28a3d4f1f3e445640337489abb10404f2d1e086be430210359ef5021964fe22d6f8e05b2463c9540ce96883fe3b278760f048f5189f2e6c452ae",
        )
        .expect("hex");
        assert_eq!(
            MessageStart::signet(&challenge),
            MessageStart([0x0a, 0x03, 0xcf, 0x40])
        );
    }
}
