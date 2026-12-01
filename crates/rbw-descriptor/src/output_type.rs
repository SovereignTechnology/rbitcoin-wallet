//! `OutputType` (`core:src/outputtype.h`, `core:src/outputtype.cpp`).

use rbw_keys::Destination;

/// A kind of address (`core:src/outputtype.h:17-23`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OutputType {
    /// P2PKH and P2SH.
    Legacy,
    /// P2WPKH or P2WSH in P2SH.
    P2shSegwit,
    /// Witness version 0.
    Bech32,
    /// Witness version 1 and above.
    Bech32m,
    /// None of those. Only a name: it is in no list and no descriptor has it.
    Unknown,
}

impl OutputType {
    /// `OUTPUT_TYPES` (`core:src/outputtype.h:25-30`).
    pub const ALL: [Self; 4] = [Self::Legacy, Self::P2shSegwit, Self::Bech32, Self::Bech32m];

    /// `FormatOutputType` (`core:src/outputtype.cpp:37-47`).
    pub fn name(self) -> &'static str {
        match self {
            Self::Legacy => "legacy",
            Self::P2shSegwit => "p2sh-segwit",
            Self::Bech32 => "bech32",
            Self::Bech32m => "bech32m",
            Self::Unknown => "unknown",
        }
    }

    /// `ParseOutputType` (`core:src/outputtype.cpp:23-35`). `unknown` is none.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.name() == name)
    }

    /// `OutputTypeFromDestination` (`core:src/outputtype.cpp:80-94`).
    pub fn of_destination(destination: &Destination) -> Option<Self> {
        match destination {
            Destination::PubKeyHash(_) | Destination::ScriptHash(_) => Some(Self::Legacy),
            Destination::WitnessV0KeyHash(_) | Destination::WitnessV0ScriptHash(_) => {
                Some(Self::Bech32)
            }
            Destination::WitnessV1Taproot(_) | Destination::WitnessUnknown(_) => {
                Some(Self::Bech32m)
            }
            Destination::None(_) | Destination::PubKey(_) | Destination::PayToAnchor => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for kind in OutputType::ALL {
            assert_eq!(OutputType::from_name(kind.name()), Some(kind));
        }
        for name in ["unknown", "", "Legacy", "bech32 "] {
            assert_eq!(OutputType::from_name(name), None);
        }
        assert_eq!(OutputType::Unknown.name(), "unknown");
    }
}
