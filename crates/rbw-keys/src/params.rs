//! The prefixes of keys and addresses on the five chains: the part of `CChainParams` that `core:src/key_io.cpp` reads.

/// The address prefixes of one chain: `base58Prefixes` and `bech32_hrp` of `core:src/kernel/chainparams.cpp`.
///
/// Testnet, testnet4, signet and regtest share every base58 prefix; testnet, testnet4 and signet share the bech32
/// prefix too, so an address does not say which of them it is for.
#[derive(Debug, PartialEq, Eq)]
pub struct AddressParams {
    /// `CChainParams::PUBKEY_ADDRESS`: the version byte of a P2PKH address.
    pub pubkey_address: u8,
    /// `CChainParams::SCRIPT_ADDRESS`: the version byte of a P2SH address.
    pub script_address: u8,
    /// `CChainParams::SECRET_KEY`: the version byte of a WIF private key.
    pub secret_key: u8,
    /// `CChainParams::EXT_PUBLIC_KEY`: `xpub` or `tpub`.
    pub ext_public_key: [u8; 4],
    /// `CChainParams::EXT_SECRET_KEY`: `xprv` or `tprv`.
    pub ext_secret_key: [u8; 4],
    /// `CChainParams::Bech32HRP`: the human-readable part of a segwit address.
    pub bech32_hrp: &'static str,
}

/// `core:src/kernel/chainparams.cpp:176-182`.
pub const MAIN: AddressParams = AddressParams {
    pubkey_address: 0,
    script_address: 5,
    secret_key: 128,
    ext_public_key: [0x04, 0x88, 0xb2, 0x1e],
    ext_secret_key: [0x04, 0x88, 0xad, 0xe4],
    bech32_hrp: "bc",
};

/// `core:src/kernel/chainparams.cpp:296-302`.
pub const TESTNET: AddressParams = AddressParams {
    pubkey_address: 111,
    script_address: 196,
    secret_key: 239,
    ext_public_key: [0x04, 0x35, 0x87, 0xcf],
    ext_secret_key: [0x04, 0x35, 0x83, 0x94],
    bech32_hrp: "tb",
};

/// `core:src/kernel/chainparams.cpp:409-415`: testnet's.
pub const TESTNET4: AddressParams = TESTNET;

/// `core:src/kernel/chainparams.cpp:564-570`: testnet's.
pub const SIGNET: AddressParams = TESTNET;

/// `core:src/kernel/chainparams.cpp:672-678`: testnet's, with its own bech32 prefix.
pub const REGTEST: AddressParams = AddressParams {
    bech32_hrp: "bcrt",
    ..TESTNET
};

impl AddressParams {
    /// The parameters of a chain by the name `ChainTypeFromString` knows it under
    /// (`core:src/util/chaintype.cpp:29-44`): `main`, `test`, `testnet4`, `signet` or `regtest`.
    pub fn by_chain_name(name: &str) -> Option<&'static AddressParams> {
        match name {
            "main" => Some(&MAIN),
            "test" => Some(&TESTNET),
            "testnet4" => Some(&TESTNET4),
            "signet" => Some(&SIGNET),
            "regtest" => Some(&REGTEST),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chains_by_name() {
        for (name, hrp, version) in [
            ("main", "bc", 0),
            ("test", "tb", 111),
            ("testnet4", "tb", 111),
            ("signet", "tb", 111),
            ("regtest", "bcrt", 111),
        ] {
            let params = AddressParams::by_chain_name(name).unwrap();
            assert_eq!((params.bech32_hrp, params.pubkey_address), (hrp, version));
        }
        assert_eq!(AddressParams::by_chain_name("testnet3"), None);
        assert_eq!(AddressParams::by_chain_name(""), None);
    }
}
