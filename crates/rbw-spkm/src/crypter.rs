//! Wallet encryption: `CCrypter` and the functions around it (`core:src/wallet/crypter.h`, `core:src/wallet/crypter.cpp`), and
//! what a wallet does with its master key (`core:src/wallet/wallet.cpp:565-625`).
//!
//! A passphrase encrypts the master key, the master key encrypts the private keys. The cipher is AES-256-CBC with PKCS#7
//! padding, with nothing that shows an altered ciphertext but the padding and, for a key, its public key.

use std::time::Duration;

use bitcoin_hashes::{HashEngine, sha512};
use rbw_keys::{Key, PubKey, SecretBytes};
use rbw_walletdb::records::MasterKey;
use rustix::rand::{GetRandomFlags, getrandom};
use zeroize::Zeroizing;

use crate::aes;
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
    ///
    /// After a method that is not known there is no key. Core has wiped the key then, and goes on to use the zeros if there
    /// was one before.
    pub fn set_key_from_passphrase(
        &mut self,
        passphrase: &[u8],
        salt: &[u8],
        rounds: u32,
        derivation_method: u32,
    ) -> bool {
        if rounds == 0 || salt.len() != WALLET_CRYPTO_SALT_SIZE {
            return false;
        }
        if derivation_method != 0 {
            self.clean_key();
            return false;
        }
        let derived = bytes_to_key_sha512_aes(salt, passphrase, rounds);
        let (key, rest) = derived.split_at(WALLET_CRYPTO_KEY_SIZE);
        for (own, byte) in self.key.iter_mut().zip(key) {
            *own = *byte;
        }
        for (own, byte) in self.iv.iter_mut().zip(rest) {
            *own = *byte;
        }
        self.key_set = true;
        true
    }

    /// `SetKey` (`core:src/wallet/crypter.cpp:63-74`): false for a key or IV of another size.
    pub fn set_key(&mut self, key: &KeyingMaterial, iv: &[u8]) -> bool {
        if key.expose().len() != WALLET_CRYPTO_KEY_SIZE || iv.len() != WALLET_CRYPTO_IV_SIZE {
            return false;
        }
        self.key.copy_from_slice(key.expose());
        self.iv.copy_from_slice(iv);
        self.key_set = true;
        true
    }

    /// `Encrypt` (`core:src/wallet/crypter.cpp:76-92`). `None` without a key. Nothing encrypts to nothing.
    pub fn encrypt(&self, plaintext: &KeyingMaterial) -> Option<Vec<u8>> {
        if !self.key_set {
            return None;
        }
        let plaintext = plaintext.expose();
        let ciphertext = aes::cbc_encrypt(&self.key, &self.iv, plaintext, /* pad */ true);
        (ciphertext.len() >= plaintext.len()).then_some(ciphertext)
    }

    /// `Decrypt` (`core:src/wallet/crypter.cpp:94-109`). `None` without a key, and for a ciphertext that is empty, not whole
    /// blocks, nothing but padding, or whose padding is wrong.
    pub fn decrypt(&self, ciphertext: &[u8]) -> Option<KeyingMaterial> {
        if !self.key_set {
            return None;
        }
        let mut plaintext = aes::cbc_decrypt(&self.key, &self.iv, ciphertext, /* pad */ true);
        if plaintext.is_empty() {
            return None;
        }
        Some(KeyingMaterial::new(std::mem::take(&mut *plaintext)))
    }

    /// `CleanKey` (`core:src/wallet/crypter.h:87-92`).
    pub fn clean_key(&mut self) {
        *self = Self::new();
    }
}

/// `BytesToKeySHA512AES` (`core:src/wallet/crypter.cpp:15-39`): OpenSSL's `EVP_BytesToKey` for AES-256-CBC with SHA-512. The key and
/// the IV are the first 48 bytes.
///
/// The hash engines of `bitcoin_hashes` are not wiped (SE-051); Core's are not either.
fn bytes_to_key_sha512_aes(salt: &[u8], passphrase: &[u8], rounds: u32) -> Zeroizing<[u8; 64]> {
    let mut engine = sha512::Hash::engine();
    engine.input(passphrase);
    engine.input(salt);
    let mut digest = Zeroizing::new(sha512::Hash::from_engine(engine).to_byte_array());
    for _ in 1..rounds {
        *digest = sha512::hash(&*digest).to_byte_array();
    }
    digest
}

/// `EncryptSecret` (`core:src/wallet/crypter.cpp:111-119`). The IV is the first 16 bytes of `iv`; for a key that is the double
/// SHA-256 of its public key ([`PubKey::hash`]).
pub fn encrypt_secret(
    master_key: &KeyingMaterial,
    plaintext: &KeyingMaterial,
    iv: &[u8; 32],
) -> Option<Vec<u8>> {
    with_key(master_key, iv)?.encrypt(plaintext)
}

/// `DecryptSecret` (`core:src/wallet/crypter.cpp:121-130`).
pub fn decrypt_secret(
    master_key: &KeyingMaterial,
    ciphertext: &[u8],
    iv: &[u8; 32],
) -> Option<KeyingMaterial> {
    with_key(master_key, iv)?.decrypt(ciphertext)
}

fn with_key(master_key: &KeyingMaterial, iv: &[u8; 32]) -> Option<Crypter> {
    let mut crypter = Crypter::new();
    let iv = iv.first_chunk::<WALLET_CRYPTO_IV_SIZE>()?;
    crypter.set_key(master_key, iv).then_some(crypter)
}

/// `DecryptKey` (`core:src/wallet/crypter.cpp:132-145`): the key, if it is 32 bytes, valid and of this public key. A key that is
/// not valid stops Core at an assertion.
pub fn decrypt_key(
    master_key: &KeyingMaterial,
    crypted_secret: &[u8],
    pub_key: &PubKey,
) -> Option<Key> {
    let secret = decrypt_secret(master_key, crypted_secret, &pub_key.hash())?;
    let key = Key::from_slice(secret.expose(), pub_key.is_compressed())?;
    let mut random = [0; 8];
    let filled = getrandom(&mut random, GetRandomFlags::empty());
    (filled == Ok(random.len()) && key.verify_pub_key(pub_key, &random)).then_some(key)
}

/// The time a passphrase's derivation is to take (`core:src/wallet/wallet.cpp:569`).
const TARGET_TIME: Duration = Duration::from_millis(100);

/// `EncryptMasterKey` (`core:src/wallet/wallet.cpp:565-611`): encrypts the wallet's master key with a passphrase. `master_key` has
/// the salt, the method and the rounds to start from ([`DEFAULT_DERIVE_ITERATIONS`] for a new one); it gets the rounds that
/// take 100 ms here and the encrypted key. It is not changed when the answer is false.
///
/// `clock` is a clock that does not go back; Core asks `NodeClock`. One that stands still gives the default rounds.
pub fn encrypt_master_key(
    passphrase: &[u8],
    plain_master_key: &KeyingMaterial,
    master_key: &mut MasterKey,
    clock: &mut dyn FnMut() -> Duration,
) -> bool {
    let mut crypter = Crypter::new();
    let mut updated = master_key.clone();
    // "Get the weighted average of iterations we can do in 100ms over 2 runs."
    for run in 0..2_u32 {
        let start = clock();
        let key_set = crypter.set_key_from_passphrase(
            passphrase,
            &updated.salt,
            updated.derive_iterations,
            updated.derivation_method,
        );
        let elapsed = clock().saturating_sub(start);
        if !key_set {
            return false;
        }
        if elapsed.is_zero() {
            updated.derive_iterations = DEFAULT_DERIVE_ITERATIONS;
            break;
        }
        let target = f64::from(updated.derive_iterations) * TARGET_TIME.as_secs_f64()
            / elapsed.as_secs_f64();
        if target < 1.0 || target > f64::from(u32::MAX) {
            return false;
        }
        let target = target as u32;
        let sum = u64::from(updated.derive_iterations) * u64::from(run) + u64::from(target);
        let Ok(average) = u32::try_from(sum / (u64::from(run) + 1)) else {
            return false;
        };
        updated.derive_iterations = average;
    }
    updated.derive_iterations = updated.derive_iterations.max(DEFAULT_DERIVE_ITERATIONS);
    if !crypter.set_key_from_passphrase(
        passphrase,
        &updated.salt,
        updated.derive_iterations,
        updated.derivation_method,
    ) {
        return false;
    }
    let Some(crypted_key) = crypter.encrypt(plain_master_key) else {
        return false;
    };
    updated.crypted_key = SecretBytes::new(crypted_key);
    *master_key = updated;
    true
}

/// `DecryptMasterKey` (`core:src/wallet/wallet.cpp:613-624`).
pub fn decrypt_master_key(passphrase: &[u8], master_key: &MasterKey) -> Option<KeyingMaterial> {
    let mut crypter = Crypter::new();
    if !crypter.set_key_from_passphrase(
        passphrase,
        &master_key.salt,
        master_key.derive_iterations,
        master_key.derivation_method,
    ) {
        return None;
    }
    crypter.decrypt(master_key.crypted_key.expose())
}

#[cfg(test)]
mod tests {
    use rbw_coreutil::{hex_str, try_parse_hex};
    use rbw_keys::hash::sha256;

    use super::*;

    const SALT: [u8; 8] = [0x00, 0x00, 0xde, 0xad, 0xbe, 0xef, 0x00, 0x00];

    fn hex(text: &str) -> Vec<u8> {
        try_parse_hex(text).expect("hex")
    }

    /// Thirty-two bytes that no one chose, where Core draws random ones.
    fn some_hash(number: u32) -> [u8; 32] {
        sha256(&number.to_le_bytes())
    }

    /// `TestPassphrase` (`core:src/wallet/test/wallet_crypto_tests.cpp:39-47`).
    fn passphrase_test(salt: &[u8], passphrase: &[u8], rounds: u32, correct: Option<(&str, &str)>) {
        let mut crypter = Crypter::new();
        assert!(crypter.set_key_from_passphrase(passphrase, salt, rounds, 0));
        if let Some((key, iv)) = correct {
            assert_eq!(hex_str(&*crypter.key), key);
            assert_eq!(hex_str(&*crypter.iv), iv);
        }
        for start in 0..passphrase.len() {
            let part = passphrase.get(start..).expect("a part");
            assert!(Crypter::new().set_key_from_passphrase(part, salt, rounds, 0));
        }
    }

    /// `TestDecrypt` (`core:src/wallet/test/wallet_crypto_tests.cpp:49-58`).
    fn decrypt_test(crypter: &Crypter, ciphertext: &[u8], correct: Option<&[u8]>) {
        let decrypted = crypter.decrypt(ciphertext);
        if let Some(correct) = correct {
            assert_eq!(decrypted.expect("decrypts").expose(), correct);
        }
    }

    /// `TestEncrypt` (`core:src/wallet/test/wallet_crypto_tests.cpp:60-80`).
    fn encrypt_test(crypter: &Crypter, plaintext: &[u8]) {
        for start in 0..plaintext.len() {
            let part = plaintext.get(start..).expect("a part");
            let ciphertext = crypter
                .encrypt(&KeyingMaterial::new(part.to_vec()))
                .expect("encrypts");
            decrypt_test(crypter, &ciphertext, Some(part));
        }
    }

    fn passphrase_crypter() -> Crypter {
        let mut crypter = Crypter::new();
        assert!(crypter.set_key_from_passphrase(
            b"passphrase",
            &SALT,
            DEFAULT_DERIVE_ITERATIONS,
            0
        ));
        crypter
    }

    /// `passphrase` (`core:src/wallet/test/wallet_crypto_tests.cpp:84-98`). Core's second half has up to 30000 rounds; that many of a
    /// slow build are not worth the wait.
    #[test]
    fn passphrase() {
        passphrase_test(
            &SALT,
            b"test",
            DEFAULT_DERIVE_ITERATIONS,
            Some((
                "fc7aba077ad5f4c3a0988d8daa4810d0d4a0e3bcb53af662998898f33df0556a",
                "cf2f2691526dd1aa220896fb8bf7c369",
            )),
        );
        let hash = hex_str(&some_hash(0));
        let salt = some_hash(1);
        let salt = salt.first_chunk::<8>().expect("eight bytes");
        passphrase_test(salt, hash.as_bytes(), 100, None);
    }

    /// `passphrase_zero_rounds` (`core:src/wallet/test/wallet_crypto_tests.cpp:100-105`).
    #[test]
    fn passphrase_zero_rounds() {
        let mut crypter = Crypter::new();
        assert!(!crypter.set_key_from_passphrase(b"passphrase", &SALT, 0, 0));
        assert!(crypter.set_key_from_passphrase(b"passphrase", &SALT, 1, 0));
    }

    /// `encrypt` (`core:src/wallet/test/wallet_crypto_tests.cpp:107-119`).
    #[test]
    fn encrypt() {
        let crypter = passphrase_crypter();
        encrypt_test(
            &crypter,
            &hex("22bcade09ac03ff6386914359cfe885cfeb5f77ff0d670f102f619687453b29d"),
        );
        for number in 0..100 {
            encrypt_test(&crypter, &some_hash(number));
        }
    }

    /// `decrypt` (`core:src/wallet/test/wallet_crypto_tests.cpp:121-139`).
    #[test]
    fn decrypt() {
        let crypter = passphrase_crypter();
        for ciphertext in [
            "795643ce39d736088367822cdc50535ec6f103715e3e48f4f3b1a60a08ef59ca",
            "de096f4a8f9bd97db012aa9d90d74de8cdea779c3ee8bc7633d8b5d6da703486",
            "32d0a8974e3afd9c6c3ebf4d66aa4e6419f8c173de25947f98cf8b7ace49449c",
            "e7c055cca2faa78cb9ac22c9357a90b4778ded9b2cc220a14cea49f931e596ea",
            "b88efddd668a6801d19516d6830da4ae9811988ccbaf40df8fbb72f3f4d335fd",
            "8cae76aa6a43694e961ebcb28c8ca8f8540b84153d72865e8561ddd93fa7bfa9",
        ] {
            decrypt_test(&crypter, &hex(ciphertext), None);
        }
        for number in 0..100 {
            decrypt_test(&crypter, &some_hash(number), None);
        }
    }

    #[test]
    fn keys_of_other_sizes_and_methods() {
        let mut crypter = Crypter::new();
        let text = KeyingMaterial::new(vec![1; 32]);
        assert!(crypter.encrypt(&text).is_none());
        assert!(crypter.decrypt(&[0; 16]).is_none());
        assert!(!crypter.set_key(&KeyingMaterial::new(vec![1; 31]), &[0; 16]));
        assert!(!crypter.set_key(&text, &[0; 15]));
        assert!(!crypter.set_key_from_passphrase(b"x", &[0; 7], 1, 0));
        assert!(!crypter.set_key_from_passphrase(b"x", &SALT, 1, 1));
        assert!(crypter.encrypt(&text).is_none());
        assert!(crypter.set_key(&text, &[0; 16]));
        assert!(crypter.encrypt(&text).is_some());
        // Nothing encrypts to nothing, and that does not decrypt.
        assert_eq!(
            crypter.encrypt(&KeyingMaterial::new(Vec::new())),
            Some(Vec::new())
        );
        assert!(crypter.decrypt(&[]).is_none());
        // A method that is not known leaves no key.
        assert!(!crypter.set_key_from_passphrase(b"x", &SALT, 1, 1));
        assert!(crypter.encrypt(&text).is_none());
    }

    #[test]
    fn a_key_is_found_by_its_public_key() {
        let master = KeyingMaterial::new(some_hash(5).to_vec());
        let key = Key::from_slice(&some_hash(6), true).expect("a key");
        let pub_key = key.pub_key();
        let crypted = encrypt_secret(
            &master,
            &KeyingMaterial::new(key.expose_secret().to_vec()),
            &pub_key.hash(),
        )
        .expect("encrypts");
        assert_eq!(crypted.len(), 48);
        assert!(decrypt_key(&master, &crypted, &pub_key) == Some(key));
        // Another master key, another public key, another size, a key that is not one.
        let other = KeyingMaterial::new(some_hash(7).to_vec());
        assert!(decrypt_key(&other, &crypted, &pub_key).is_none());
        let other = Key::from_slice(&some_hash(8), true)
            .expect("a key")
            .pub_key();
        assert!(decrypt_key(&master, &crypted, &other).is_none());
        for secret in [vec![1; 31], vec![0; 32], vec![0xff; 32]] {
            let crypted = encrypt_secret(&master, &KeyingMaterial::new(secret), &pub_key.hash())
                .expect("encrypts");
            assert!(decrypt_key(&master, &crypted, &pub_key).is_none());
        }
    }

    fn new_master_key() -> MasterKey {
        MasterKey {
            crypted_key: SecretBytes::new(Vec::new()),
            salt: SALT.to_vec(),
            derivation_method: 0,
            derive_iterations: DEFAULT_DERIVE_ITERATIONS,
            other_derivation_parameters: Vec::new(),
        }
    }

    /// A clock on which the runs take these times.
    fn clock(runs: &[Duration]) -> impl FnMut() -> Duration + use<> {
        let mut times = Vec::new();
        let mut now = Duration::from_secs(1);
        for run in runs {
            times.push(now);
            now += *run;
            times.push(now);
        }
        let mut times = times.into_iter();
        move || times.next().expect("no more than that")
    }

    #[test]
    fn master_key() {
        let plain = KeyingMaterial::new(some_hash(9).to_vec());
        // A clock that stands still: the default rounds.
        let mut master = new_master_key();
        let mut still = || Duration::from_secs(1);
        assert!(encrypt_master_key(b"pass", &plain, &mut master, &mut still));
        assert_eq!(master.derive_iterations, DEFAULT_DERIVE_ITERATIONS);
        assert_eq!(master.crypted_key.expose().len(), 48);
        assert!(decrypt_master_key(b"pass", &master).as_ref() == Some(&plain));
        assert!(decrypt_master_key(b"pasS", &master).as_ref() != Some(&plain));

        // 50 ms: twice the rounds. Then 50 ms for those: the average of 50000 and 100000.
        let mut master = new_master_key();
        let mut fast = clock(&[Duration::from_millis(50); 2]);
        assert!(encrypt_master_key(b"pass", &plain, &mut master, &mut fast));
        assert_eq!(master.derive_iterations, 75_000);
        assert!(decrypt_master_key(b"pass", &master).as_ref() == Some(&plain));

        // A slow machine: never below the default.
        let mut master = new_master_key();
        let mut slow = clock(&[Duration::from_secs(1); 2]);
        assert!(encrypt_master_key(b"pass", &plain, &mut master, &mut slow));
        assert_eq!(master.derive_iterations, DEFAULT_DERIVE_ITERATIONS);

        // Less than one round, more than fit, a salt of another size: nothing is changed.
        for (salt, time) in [
            (SALT.to_vec(), Duration::from_secs(1_000_000)),
            (SALT.to_vec(), Duration::from_nanos(1)),
            (vec![0; 9], Duration::from_secs(1)),
        ] {
            let mut master = new_master_key();
            master.salt = salt;
            let before = master.clone();
            let mut clock = clock(&[time]);
            assert!(!encrypt_master_key(
                b"pass",
                &plain,
                &mut master,
                &mut clock
            ));
            assert!(master == before);
        }
    }

    #[test]
    fn debug_shows_nothing() {
        assert_eq!(format!("{:?}", passphrase_crypter()), "Crypter(<redacted>)");
    }
}
