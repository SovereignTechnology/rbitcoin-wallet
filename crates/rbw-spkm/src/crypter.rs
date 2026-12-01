//! Wallet encryption: `CCrypter` and the functions around it (`core:src/wallet/crypter.h`, `core:src/wallet/crypter.cpp`), and
//! what a wallet does with its master key (`core:src/wallet/wallet.cpp:565-625`).
//!
//! A passphrase encrypts the master key, the master key encrypts the private keys. The cipher is AES-256-CBC with PKCS#7
//! padding, with nothing that shows an altered ciphertext but the padding and, for a key, its public key.

use std::time::Duration;

use rbw_keys::{Key, PubKey, SecretBytes};
use rbw_walletdb::records::MasterKey;
use zeroize::Zeroizing;

use crate::redacted_debug;

/// `WALLET_CRYPTO_KEY_SIZE` (`core:src/wallet/crypter.h:14`).
pub const WALLET_CRYPTO_KEY_SIZE: usize = 32;
/// `WALLET_CRYPTO_SALT_SIZE` (`core:src/wallet/crypter.h:15`).
pub const WALLET_CRYPTO_SALT_SIZE: usize = 8;
/// `WALLET_CRYPTO_IV_SIZE` (`core:src/wallet/crypter.h:16`).
pub const WALLET_CRYPTO_IV_SIZE: usize = 16;
/// `CMasterKey::DEFAULT_DERIVE_ITERATIONS` (`core:src/wallet/crypter.h:48`): also the least number of rounds.
pub const DEFAULT_DERIVE_ITERATIONS: u32 = 25_000;

/// `CKeyingMaterial` (`core:src/wallet/crypter.h:63`): a key or what is encrypted with one, wiped when it is dropped.
pub type KeyingMaterial = SecretBytes;

/// `CCrypter` (`core:src/wallet/crypter.h:71-105`): AES-256-CBC with one key and one IV.
pub struct Crypter {
    key: Zeroizing<[u8; WALLET_CRYPTO_KEY_SIZE]>,
    iv: Zeroizing<[u8; WALLET_CRYPTO_IV_SIZE]>,
    key_set: bool,
}

redacted_debug! {
    Crypter => "Crypter",
}

impl Default for Crypter {
    fn default() -> Self {
        Self::new()
    }
}

impl Crypter {
    /// One without a key.
    pub fn new() -> Self {
        Self {
            key: Zeroizing::new([0; WALLET_CRYPTO_KEY_SIZE]),
            iv: Zeroizing::new([0; WALLET_CRYPTO_IV_SIZE]),
            key_set: false,
        }
    }

    /// `SetKeyFromPassphrase` (`core:src/wallet/crypter.cpp:41-61`): false for no rounds, a salt that is not 8 bytes or a
    /// derivation method other than 0.
    pub fn set_key_from_passphrase(
        &mut self,
        _passphrase: &[u8],
        _salt: &[u8],
        _rounds: u32,
        _derivation_method: u32,
    ) -> bool {
        false
    }

    /// `SetKey` (`core:src/wallet/crypter.cpp:63-74`): false for a key or IV of another size.
    pub fn set_key(&mut self, _key: &KeyingMaterial, _iv: &[u8]) -> bool {
        false
    }

    /// `Encrypt` (`core:src/wallet/crypter.cpp:76-92`). `None` without a key.
    pub fn encrypt(&self, _plaintext: &KeyingMaterial) -> Option<Vec<u8>> {
        None
    }

    /// `Decrypt` (`core:src/wallet/crypter.cpp:94-109`). `None` without a key, and for a ciphertext that is empty, not whole
    /// blocks, or whose padding is wrong.
    pub fn decrypt(&self, _ciphertext: &[u8]) -> Option<KeyingMaterial> {
        None
    }

    /// `CleanKey` (`core:src/wallet/crypter.h:87-92`).
    pub fn clean_key(&mut self) {
        *self = Self::new();
    }
}

/// `EncryptSecret` (`core:src/wallet/crypter.cpp:111-119`). The IV is the first 16 bytes of `iv`; for a key that is the double
/// SHA-256 of its public key ([`PubKey::hash`]).
pub fn encrypt_secret(
    _master_key: &KeyingMaterial,
    _plaintext: &KeyingMaterial,
    _iv: &[u8; 32],
) -> Option<Vec<u8>> {
    None
}

/// `DecryptSecret` (`core:src/wallet/crypter.cpp:121-128`).
pub fn decrypt_secret(
    _master_key: &KeyingMaterial,
    _ciphertext: &[u8],
    _iv: &[u8; 32],
) -> Option<KeyingMaterial> {
    None
}

/// `DecryptKey` (`core:src/wallet/crypter.cpp:132-145`): the key, if it is 32 bytes, valid and of this public key.
pub fn decrypt_key(
    _master_key: &KeyingMaterial,
    _crypted_secret: &[u8],
    _pub_key: &PubKey,
) -> Option<Key> {
    None
}

/// `EncryptMasterKey` (`core:src/wallet/wallet.cpp:565-611`): encrypts the wallet's master key with a passphrase. `master_key` has
/// the salt, the method and the rounds to start from ([`DEFAULT_DERIVE_ITERATIONS`] for a new one); it gets the rounds that
/// take 100 ms here and the encrypted key. It is not changed when the answer is false.
///
/// `clock` is a clock that does not go back; Core asks `NodeClock`. One that stands still gives the default rounds.
pub fn encrypt_master_key(
    _passphrase: &[u8],
    _plain_master_key: &KeyingMaterial,
    _master_key: &mut MasterKey,
    _clock: &mut dyn FnMut() -> Duration,
) -> bool {
    false
}

/// `DecryptMasterKey` (`core:src/wallet/wallet.cpp:613-624`).
pub fn decrypt_master_key(_passphrase: &[u8], _master_key: &MasterKey) -> Option<KeyingMaterial> {
    None
}
