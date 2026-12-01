//! Finding the keys to sign with: `SignTransaction`, `SignMessage` and `FillPSBT` of the descriptor manager
//! (`core:src/wallet/scriptpubkeyman.cpp:1271-1334`, `:1346-1471`).

use std::fmt;

/// `SigningResult` (`core:src/common/signmessage.h:44-48`) without `OK`. `Display` is `SigningResultString`
/// (`core:src/common/signmessage.cpp:81-92`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningError {
    /// `PRIVATE_KEY_NOT_AVAILABLE`.
    PrivateKeyNotAvailable,
    /// `SIGNING_FAILED`.
    SigningFailed,
}

impl fmt::Display for SigningError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::PrivateKeyNotAvailable => "Private key not available",
            Self::SigningFailed => "Sign failed",
        })
    }
}

impl std::error::Error for SigningError {}

/// `PSBTFillOptions` (`core:src/common/types.h:31-51`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PsbtFillOptions {
    /// Whether to sign.
    pub sign: bool,
    /// The sighash type to sign with, when the PSBT has none.
    pub sighash_type: Option<i32>,
    /// Whether to make the final script and witness where that can be done.
    pub finalize: bool,
    /// Whether to put in key paths.
    pub bip32_derivs: bool,
}

impl Default for PsbtFillOptions {
    fn default() -> Self {
        Self {
            sign: true,
            sighash_type: None,
            finalize: true,
            bip32_derivs: true,
        }
    }
}
