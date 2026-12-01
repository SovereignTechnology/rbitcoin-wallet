//! The types of records (`core:src/psbt.h:32-90`): the first byte of a record's key.

/// `PSBT_MAGIC_BYTES` (`core:src/psbt.h:33`).
pub const MAGIC: [u8; 5] = [b'p', b's', b'b', b't', 0xff];

/// `PSBT_SEPARATOR` (`core:src/psbt.h:90`): the end of a map. It reads as a key of length 0.
pub const SEPARATOR: u8 = 0x00;

/// The records of the global map (`core:src/psbt.h:36-44`).
pub mod global {
    pub const UNSIGNED_TX: u8 = 0x00;
    pub const XPUB: u8 = 0x01;
    pub const TX_VERSION: u8 = 0x02;
    pub const FALLBACK_LOCKTIME: u8 = 0x03;
    pub const INPUT_COUNT: u8 = 0x04;
    pub const OUTPUT_COUNT: u8 = 0x05;
    pub const TX_MODIFIABLE: u8 = 0x06;
    pub const VERSION: u8 = 0xfb;
    pub const PROPRIETARY: u8 = 0xfc;
}

/// The records of an input map (`core:src/psbt.h:47-74`).
pub mod input {
    pub const NON_WITNESS_UTXO: u8 = 0x00;
    pub const WITNESS_UTXO: u8 = 0x01;
    pub const PARTIAL_SIG: u8 = 0x02;
    pub const SIGHASH: u8 = 0x03;
    pub const REDEEM_SCRIPT: u8 = 0x04;
    pub const WITNESS_SCRIPT: u8 = 0x05;
    pub const BIP32_DERIVATION: u8 = 0x06;
    pub const SCRIPT_SIG: u8 = 0x07;
    pub const SCRIPT_WITNESS: u8 = 0x08;
    pub const RIPEMD160: u8 = 0x0a;
    pub const SHA256: u8 = 0x0b;
    pub const HASH160: u8 = 0x0c;
    pub const HASH256: u8 = 0x0d;
    pub const PREVIOUS_TXID: u8 = 0x0e;
    pub const OUTPUT_INDEX: u8 = 0x0f;
    pub const SEQUENCE: u8 = 0x10;
    pub const REQUIRED_TIME_LOCKTIME: u8 = 0x11;
    pub const REQUIRED_HEIGHT_LOCKTIME: u8 = 0x12;
    pub const TAP_KEY_SIG: u8 = 0x13;
    pub const TAP_SCRIPT_SIG: u8 = 0x14;
    pub const TAP_LEAF_SCRIPT: u8 = 0x15;
    pub const TAP_BIP32_DERIVATION: u8 = 0x16;
    pub const TAP_INTERNAL_KEY: u8 = 0x17;
    pub const TAP_MERKLE_ROOT: u8 = 0x18;
    pub const MUSIG2_PARTICIPANT_PUBKEYS: u8 = 0x1a;
    pub const MUSIG2_PUB_NONCE: u8 = 0x1b;
    pub const MUSIG2_PARTIAL_SIG: u8 = 0x1c;
    pub const PROPRIETARY: u8 = 0xfc;
}

/// The records of an output map (`core:src/psbt.h:77-86`).
pub mod output {
    pub const REDEEM_SCRIPT: u8 = 0x00;
    pub const WITNESS_SCRIPT: u8 = 0x01;
    pub const BIP32_DERIVATION: u8 = 0x02;
    pub const AMOUNT: u8 = 0x03;
    pub const SCRIPT: u8 = 0x04;
    pub const TAP_INTERNAL_KEY: u8 = 0x05;
    pub const TAP_TREE: u8 = 0x06;
    pub const TAP_BIP32_DERIVATION: u8 = 0x07;
    pub const MUSIG2_PARTICIPANT_PUBKEYS: u8 = 0x08;
    pub const PROPRIETARY: u8 = 0xfc;
}
