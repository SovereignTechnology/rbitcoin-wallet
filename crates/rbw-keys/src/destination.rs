//! Destinations: `CTxDestination` (`core:src/addresstype.h`, `core:src/addresstype.cpp`).

use crate::hash::{hash160, sha256};
use crate::opcode::{OP_0, OP_1, OP_CHECKSIG, OP_DUP, OP_EQUAL, OP_EQUALVERIFY, OP_HASH160};
use crate::pubkey::{PubKey, XOnlyPubKey};
use crate::script::{Script, encode_op_n};
use crate::secret::redacted_debug;
use crate::solver::{TxoutType, solve};

/// `ANCHOR_BYTES` (`core:src/addresstype.h:121`): the witness program of pay-to-anchor.
pub const ANCHOR_BYTES: [u8; 2] = [0x4e, 0x73];

/// A witness program of a version and size without a meaning of their own: `WitnessUnknown`
/// (`core:src/addresstype.h:95-118`).
///
/// The version is at most 16. Core's is not bounded, and Core stops when it makes a script of a greater one
/// (`EncodeOP_N`, `core:src/script/script.h:517`).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WitnessUnknown {
    version: u8,
    program: Vec<u8>,
}

impl WitnessUnknown {
    /// A program of any size. `None` for a version above 16.
    pub fn new(version: u8, program: Vec<u8>) -> Option<Self> {
        (version <= 16).then_some(Self { version, program })
    }

    /// `GetWitnessVersion` (`core:src/addresstype.h:105`).
    pub fn version(&self) -> u8 {
        self.version
    }

    /// `GetWitnessProgram` (`core:src/addresstype.h:106`).
    pub fn program(&self) -> &[u8] {
        &self.program
    }
}

/// What a scriptPubKey pays to: `CTxDestination` (`core:src/addresstype.h:143`). The order is that of the variant: by kind
/// and then by content.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Destination {
    /// `CNoDestination`: no address; perhaps the script.
    None(Script),
    /// `PubKeyDestination`: P2PK, which has no address either.
    PubKey(PubKey),
    /// `PKHash`: P2PKH.
    PubKeyHash([u8; 20]),
    /// `ScriptHash`: P2SH.
    ScriptHash([u8; 20]),
    /// `WitnessV0ScriptHash`: P2WSH.
    WitnessV0ScriptHash([u8; 32]),
    /// `WitnessV0KeyHash`: P2WPKH.
    WitnessV0KeyHash([u8; 20]),
    /// `WitnessV1Taproot`: P2TR, the output key.
    WitnessV1Taproot(XOnlyPubKey),
    /// `PayToAnchor`.
    PayToAnchor,
    /// `WitnessUnknown`.
    WitnessUnknown(WitnessUnknown),
}

redacted_debug! {
    WitnessUnknown => "WitnessUnknown",
    Destination => "Destination",
}

impl Destination {
    /// `PKHash(const CPubKey&)` (`core:src/addresstype.cpp:23`).
    pub fn pub_key_hash(key: &PubKey) -> Self {
        Self::PubKeyHash(key.id().0)
    }

    /// `WitnessV0KeyHash(const CPubKey&)` (`core:src/addresstype.cpp:26`).
    pub fn witness_v0_key_hash(key: &PubKey) -> Self {
        Self::WitnessV0KeyHash(key.id().0)
    }

    /// `ScriptHash(const CScript&)` (`core:src/addresstype.cpp:20`).
    pub fn script_hash(script: &Script) -> Self {
        Self::ScriptHash(hash160(script.as_bytes()))
    }

    /// `WitnessV0ScriptHash(const CScript&)` (`core:src/addresstype.cpp:44-47`).
    pub fn witness_v0_script_hash(script: &Script) -> Self {
        Self::WitnessV0ScriptHash(sha256(script.as_bytes()))
    }
}

impl Default for Destination {
    /// `CNoDestination()` without a script, as a default-made variant is.
    fn default() -> Self {
        Self::None(Script::new())
    }
}

/// `ExtractDestination` (`core:src/addresstype.cpp:49-105`): what a script pays to, and whether that has an address. P2PK
/// is found and has none.
pub fn extract_destination(script: &Script) -> (bool, Destination) {
    let (kind, solutions) = solve(script);
    let first = solutions.first().map(Vec::as_slice).unwrap_or_default();
    let hash20 = <[u8; 20]>::try_from(first);
    let hash32 = <[u8; 32]>::try_from(first);
    let found = match kind {
        TxoutType::PubKey => {
            let key = PubKey::from_slice(first);
            return (
                false,
                if key.is_valid() {
                    Destination::PubKey(key)
                } else {
                    Destination::None(script.clone())
                },
            );
        }
        TxoutType::PubKeyHash => hash20.ok().map(Destination::PubKeyHash),
        TxoutType::ScriptHash => hash20.ok().map(Destination::ScriptHash),
        TxoutType::WitnessV0KeyHash => hash20.ok().map(Destination::WitnessV0KeyHash),
        TxoutType::WitnessV0ScriptHash => hash32.ok().map(Destination::WitnessV0ScriptHash),
        TxoutType::WitnessV1Taproot => hash32
            .ok()
            .map(|key| Destination::WitnessV1Taproot(XOnlyPubKey(key))),
        TxoutType::Anchor => Some(Destination::PayToAnchor),
        TxoutType::WitnessUnknown => match solutions.as_slice() {
            [version, program] => version
                .first()
                .and_then(|&version| WitnessUnknown::new(version, program.clone()))
                .map(Destination::WitnessUnknown),
            _ => None,
        },
        TxoutType::Multisig | TxoutType::NullData | TxoutType::NonStandard => None,
    };
    match found {
        Some(destination) => (true, destination),
        None => (false, Destination::None(script.clone())),
    }
}

/// `GetScriptForDestination` (`core:src/addresstype.cpp:107-169`): the script that pays to it, and the script itself for
/// [`Destination::None`].
pub fn script_for_destination(destination: &Destination) -> Script {
    let script = Script::new();
    match destination {
        Destination::None(script) => script.clone(),
        Destination::PubKey(key) => script.data(key.as_bytes()).op(OP_CHECKSIG),
        Destination::PubKeyHash(hash) => script
            .op(OP_DUP)
            .op(OP_HASH160)
            .data(hash)
            .op(OP_EQUALVERIFY)
            .op(OP_CHECKSIG),
        Destination::ScriptHash(hash) => script.op(OP_HASH160).data(hash).op(OP_EQUAL),
        Destination::WitnessV0KeyHash(hash) => script.op(OP_0).data(hash),
        Destination::WitnessV0ScriptHash(hash) => script.op(OP_0).data(hash),
        Destination::WitnessV1Taproot(key) => script.op(OP_1).data(&key.0),
        Destination::PayToAnchor => script.op(OP_1).data(&ANCHOR_BYTES),
        Destination::WitnessUnknown(unknown) => {
            // The version is at most 16.
            let opcode = encode_op_n(unknown.version()).unwrap_or(OP_0);
            script.op(opcode).data(unknown.program())
        }
    }
}

/// `IsValidDestination` (`core:src/addresstype.cpp:152-173`): whether it is of a kind that has an address.
pub fn is_valid_destination(destination: &Destination) -> bool {
    !matches!(destination, Destination::None(_) | Destination::PubKey(_))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_shows_nothing() {
        for destination in [
            Destination::default(),
            Destination::PubKeyHash([0xab; 20]),
            Destination::WitnessV1Taproot(XOnlyPubKey([0xab; 32])),
            Destination::WitnessUnknown(WitnessUnknown::new(2, vec![0xab; 4]).unwrap()),
        ] {
            assert_eq!(format!("{destination:?}"), "Destination(<redacted>)");
        }
        assert_eq!(WitnessUnknown::new(17, Vec::new()), None);
    }
}
