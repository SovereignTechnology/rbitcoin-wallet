//! Wallet flags (`spec/05` section 6).

/// The `flags` record: bits 0 to 31 are tolerated when unknown, bits 32 to 63 are not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalletFlags(u64);

/// A flag record has a bit in 32 to 63 that this version does not know (`TOO_NEW`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnknownMandatoryFlag;

impl WalletFlags {
    /// `avoid_reuse`, the one flag a user can change later.
    pub const AVOID_REUSE: u64 = 1;
    /// `key_origin_metadata`.
    pub const KEY_ORIGIN_METADATA: u64 = 1 << 1;
    /// `last_hardened_xpub_cached`.
    pub const LAST_HARDENED_XPUB_CACHED: u64 = 1 << 2;
    /// `disable_private_keys`.
    pub const DISABLE_PRIVATE_KEYS: u64 = 1 << 32;
    /// `blank`.
    pub const BLANK: u64 = 1 << 33;
    /// `descriptor_wallet`.
    pub const DESCRIPTORS: u64 = 1 << 34;
    /// `external_signer`.
    pub const EXTERNAL_SIGNER: u64 = 1 << 35;
    /// `KNOWN_WALLET_FLAGS` (`core:src/wallet/wallet.h:150-157`).
    pub const KNOWN: u64 = Self::AVOID_REUSE
        | Self::KEY_ORIGIN_METADATA
        | Self::LAST_HARDENED_XPUB_CACHED
        | Self::DISABLE_PRIVATE_KEYS
        | Self::BLANK
        | Self::DESCRIPTORS
        | Self::EXTERNAL_SIGNER;

    /// `LoadWalletFlags` (`core:src/wallet/wallet.cpp:1808-1818`).
    pub fn load(bits: u64) -> Result<Self, UnknownMandatoryFlag> {
        if ((bits & Self::KNOWN) >> 32) ^ (bits >> 32) != 0 {
            return Err(UnknownMandatoryFlag);
        }
        Ok(Self(bits))
    }

    /// Flags of a new wallet. `None` when a bit is not known: we set none of those (WF-120).
    pub fn new(bits: u64) -> Option<Self> {
        (bits & !Self::KNOWN == 0).then_some(Self(bits))
    }

    /// The record's number, unknown tolerated bits included.
    pub fn bits(self) -> u64 {
        self.0
    }

    /// Whether every bit of `flag` is set.
    pub fn has(self, flag: u64) -> bool {
        self.0 & flag == flag
    }

    /// The flags with the known bits of `flag` set.
    #[must_use]
    pub fn with(self, flag: u64) -> Self {
        Self(self.0 | (flag & Self::KNOWN))
    }

    /// The flags with the known bits of `flag` cleared.
    #[must_use]
    pub fn without(self, flag: u64) -> Self {
        Self(self.0 & !(flag & Self::KNOWN))
    }

    /// The names of the known flags that are set, in Core's order (`WALLET_FLAG_TO_STRING`, a map by flag:
    /// `core:src/wallet/wallet.h:162-170`).
    pub fn names(self) -> Vec<&'static str> {
        [
            (Self::AVOID_REUSE, "avoid_reuse"),
            (Self::KEY_ORIGIN_METADATA, "key_origin_metadata"),
            (Self::LAST_HARDENED_XPUB_CACHED, "last_hardened_xpub_cached"),
            (Self::DISABLE_PRIVATE_KEYS, "disable_private_keys"),
            (Self::BLANK, "blank"),
            (Self::DESCRIPTORS, "descriptor_wallet"),
            (Self::EXTERNAL_SIGNER, "external_signer"),
        ]
        .into_iter()
        .filter_map(|(flag, name)| self.has(flag).then_some(name))
        .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mandatory_bits() {
        for bit in 0..64_u32 {
            let flag = 1_u64 << bit;
            let known = [0, 1, 2, 32, 33, 34, 35].contains(&bit);
            assert_eq!(WalletFlags::load(flag).is_ok(), known || bit < 32, "{bit}");
            assert_eq!(WalletFlags::new(flag).is_some(), known, "{bit}");
        }
        assert_eq!(WalletFlags::load(u64::MAX), Err(UnknownMandatoryFlag));
    }

    #[test]
    fn unknown_tolerated_bits_stay() {
        let flags = WalletFlags::load(0x4_0000_0000 | 1 << 3 | 1 << 31).expect("tolerated");
        assert_eq!(
            flags
                .with(WalletFlags::AVOID_REUSE)
                .without(WalletFlags::AVOID_REUSE)
                .bits(),
            flags.bits()
        );
        assert_eq!(flags.without(1 << 3).with(1 << 4).bits(), flags.bits());
    }

    /// The values of `conformance/probes/core-32.1` and their names in `getwalletinfo`.
    #[test]
    fn measured_values() {
        for (bits, names) in [
            (
                25_769_803_780_u64,
                &["last_hardened_xpub_cached", "blank", "descriptor_wallet"][..],
            ),
            (
                21_474_836_484,
                &[
                    "last_hardened_xpub_cached",
                    "disable_private_keys",
                    "descriptor_wallet",
                ],
            ),
            (
                0x4_0000_0005,
                &[
                    "avoid_reuse",
                    "last_hardened_xpub_cached",
                    "descriptor_wallet",
                ],
            ),
        ] {
            assert_eq!(WalletFlags::load(bits).expect("known").names(), names);
        }
    }
}
