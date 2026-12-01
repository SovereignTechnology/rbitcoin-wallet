//! The keys of a descriptor wallet: a port of Bitcoin Core v32.1's descriptor key manager and of its wallet encryption.
//!
//! | Module | Core |
//! |---|---|
//! | [`spkm`] | `ScriptPubKeyMan`, the interface (`core:src/wallet/scriptpubkeyman.h:79-155`) |
//! | [`descriptor_spkm`] | `DescriptorScriptPubKeyMan` (`core:src/wallet/scriptpubkeyman.h:278-408`) |
//! | [`storage`] | `WalletStorage` (`core:src/wallet/scriptpubkeyman.h:40-58`) |
//! | [`wallet_descriptor`] | `WalletDescriptor`, `GenerateWalletDescriptor` (`core:src/wallet/walletutil.h`) |
//! | [`crypter`] | `CCrypter` and the functions around it (`core:src/wallet/crypter.h`), AES-256-CBC |
//! | [`load`] | the part of a load that needs descriptors (`core:src/wallet/walletdb.cpp:759-915`) |
//! | [`signing`] | `SignTransaction`, `SignMessage`, `FillPSBT` of the manager |
//!
//! The flags of a wallet are `rbw_walletdb::flags`.
//!
//! # What is not built
//!
//! * **The call into `rbw-sign`.** `SignTransaction` and `FillPSBT` find the keys and stop there; the module [`signing`] says
//!   where. `SignMessage` is whole.
//! * The MuSig2 secret nonces of a manager (`core:src/wallet/scriptpubkeyman.h:297-309`), which come with `rbw-sign`.
//! * `ExternalSignerScriptPubKeyMan`. It is another type that implements [`ScriptPubKeyMan`]: it has a
//!   [`DescriptorScriptPubKeyMan`] and answers with it, but for `FillPSBT`.
//! * `LegacyDataSPKM`, migration.
//!
//! # Secrets
//!
//! Descriptors, scripts, addresses and public keys are as sensitive as private keys (`spec/06-security.md` SE-001). `Debug`
//! of the types that hold one is the type's name. Error texts are Core's, and none of them quotes one. Log lines are Core's
//! without arguments but an index. Passphrases, keys and the AES key schedule are wiped when they are dropped; SE-051 says what cannot
//! be.
//!
//! Where Core asserts, a function answers an error ([`SpkmError::Internal`]) or nothing. No function panics.

#![allow(dead_code)] // Until the bodies are there.

mod aes;
pub mod crypter;
pub mod descriptor_spkm;
pub mod load;
pub mod signing;
pub mod spkm;
pub mod storage;
pub mod wallet_descriptor;

pub use crypter::KeyingMaterial;
pub use descriptor_spkm::{CryptedKeyMap, DescriptorScriptPubKeyMan, KeyMap};
pub use load::LoadCheck;
pub use signing::{PsbtFillOptions, SigningError};
pub use spkm::{
    DEFAULT_KEYPOOL_SIZE, KeyMetadata, ScriptPubKeyMan, SpkmError, UNKNOWN_TIME, WalletDestination,
};
pub use storage::{WalletStorage, private_keys_refused};
pub use wallet_descriptor::{
    WalletDescriptor, generate_wallet_descriptor, write_descriptor_cache_items,
};

/// `Debug` as the type's name and `<redacted>`, for types that hold keys, scripts or descriptors.
macro_rules! redacted_debug {
    ($($ty:ty => $name:literal),* $(,)?) => {$(
        impl std::fmt::Debug for $ty {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!($name, "(<redacted>)"))
            }
        }
    )*};
}
pub(crate) use redacted_debug;
