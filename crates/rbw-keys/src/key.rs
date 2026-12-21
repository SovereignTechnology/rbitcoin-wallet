//! Private keys: `CKey` and `KeyPair` (`core:src/key.h`, `core:src/key.cpp`).

use std::fmt;

use rbw_coreutil::timing_resistant_equal;
use secp256k1::ecdsa::{self, RecoverableSignature};
use secp256k1::{Keypair, Message, Scalar, SecretKey, schnorr};
use zeroize::{Zeroize, Zeroizing};

use crate::bip32::{ChainCode, HARDENED_FLAG};
use crate::hash::{bip32_hash, hash256};
use crate::pubkey::{COMPACT_SIGNATURE_SIZE, PubKey, XOnlyPubKey};
use crate::secret::{SecretArray, SecretBytes, redacted_debug};

/// `CKey::SIZE` (`core:src/key.h:45`): the DER form of a key whose public key is uncompressed.
pub const SIZE: usize = 279;

/// `CKey::COMPRESSED_SIZE` (`core:src/key.h:46`): the DER form of a key whose public key is compressed.
pub const COMPRESSED_SIZE: usize = 214;

/// Why a signature was not made. Core's functions stop the process (`assert`) or answer false in these cases.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignError {
    /// The signature that was made does not verify: something corrupted it (`core:src/key.cpp:229-234`, `:263-270`,
    /// `:446-451`). It has been discarded.
    SelfCheck,
    /// The private key and its tweak sum to zero, or the tweak is not below the group order
    /// (`core:src/key.cpp:435-437`). No one can find such a tweak by trying.
    Tweak,
    /// The key was not accepted by libsecp256k1. A [`Key`] is checked when it is made, so this is memory corruption.
    Key,
}

impl fmt::Display for SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::SelfCheck => "the signature does not verify",
            Self::Tweak => "the key cannot be tweaked",
            Self::Key => "the private key is not valid",
        })
    }
}

impl std::error::Error for SignError {}

/// A `SecretKey` that is overwritten when dropped, as far as a `Copy` type can be.
pub(crate) struct Scoped(pub(crate) SecretKey);

impl Drop for Scoped {
    fn drop(&mut self) {
        self.0.non_secure_erase();
    }
}

/// Mixes the bytes into the blinding of secret-key operations on this thread: `secp256k1_context_randomize`, which Core
/// calls once with 32 random bytes when it starts (`core:src/key.cpp:474-480`). Every thread that signs needs its own
/// call; without one the operations are correct, and better protected against timing than against power analysis.
pub fn randomize_context(seed: &[u8; 32]) {
    secp256k1::rerandomize_global_context(seed);
}

/// A private key: `CKey` (`core:src/key.h:39-228`).
///
/// Core's `CKey` can be invalid; this type cannot, and what makes one answers `None` instead. The bytes are in memory of
/// their own, locked where the kernel allows it (best effort, `spec/06-security.md` §7), and overwritten when dropped;
/// equality takes the same time wherever two keys differ; there is no `Display`, and `Debug` shows nothing.
#[derive(Clone)]
pub struct Key {
    data: SecretArray,
    compressed: bool,
}

redacted_debug!(Key => "Key");

impl PartialEq for Key {
    /// `operator==` (`core:src/key.h:99-104`), with a comparison whose time does not depend on the bytes.
    fn eq(&self, other: &Self) -> bool {
        timing_resistant_equal(self.data.bytes(), other.data.bytes())
            && self.compressed == other.compressed
    }
}

impl Eq for Key {}

impl Key {
    /// `Set` (`core:src/key.h:107-119`): the key with these bytes. `None` unless there are 32 of them and they are a number
    /// from 1 to the group order minus 1 (`Check`, `core:src/key.cpp:159-161`).
    pub fn from_slice(bytes: &[u8], compressed: bool) -> Option<Self> {
        let data = SecretArray::copy_of(bytes.first_chunk().filter(|_| bytes.len() == 32)?);
        let key = Self { data, compressed };
        key.curve().is_some().then_some(key)
    }

    /// `MakeNewKey` (`core:src/key.cpp:163-169`): bytes from a source of strong random ones, drawn again until they are a
    /// key. The source is the caller's; an error from it is passed on. A source that never gives a key never ends this,
    /// as in Core.
    pub fn generate<E>(
        compressed: bool,
        mut fill: impl FnMut(&mut [u8; 32]) -> Result<(), E>,
    ) -> Result<Self, E> {
        let mut bytes = Zeroizing::new([0; 32]);
        loop {
            fill(&mut bytes)?;
            if let Some(key) = Self::from_slice(&*bytes, compressed) {
                return Ok(key);
            }
        }
    }

    /// The 32 bytes. Never pass them to a log line, an error text, argv or an environment variable.
    pub fn expose_secret(&self) -> &[u8; 32] {
        self.data.bytes()
    }

    /// `IsCompressed` (`core:src/key.h:131`): whether the public key is to be compressed.
    pub fn is_compressed(&self) -> bool {
        self.compressed
    }

    /// The key as libsecp256k1 takes it. `None` when the bytes are not a key.
    pub(crate) fn curve(&self) -> Option<Scoped> {
        SecretKey::from_secret_bytes(*self.data.bytes())
            .ok()
            .map(Scoped)
    }

    /// `GetPubKey` (`core:src/key.cpp:184-195`).
    pub fn pub_key(&self) -> PubKey {
        // A `Key` is checked when it is made; where Core asserts, the answer is the invalid key.
        self.curve().map_or(PubKey::INVALID, |key| {
            PubKey::from_point(&key.0.public_key(), self.compressed)
        })
    }

    /// `GetPrivKey` (`core:src/key.cpp:171-182`, `ec_seckey_export_der` at `:97-157`): the DER form wallet files hold.
    pub fn to_der(&self) -> SecretBytes {
        let (begin, middle): (&[u8], &[u8]) = if self.compressed {
            (&DER_BEGIN_COMPRESSED, &DER_MIDDLE_COMPRESSED)
        } else {
            (&DER_BEGIN, &DER_MIDDLE)
        };
        let mut out = Vec::with_capacity(SIZE);
        out.extend_from_slice(begin);
        out.extend_from_slice(self.data.bytes());
        out.extend_from_slice(middle);
        out.extend_from_slice(self.pub_key().as_bytes());
        SecretBytes::new(out)
    }

    /// `Load` with `fSkipCheck` (`core:src/key.cpp:280-289`): the private key in a DER form, for a public key whose match is
    /// not checked. The DER's own public key is not looked at; `pub_key` says only whether it is compressed.
    pub fn load_unchecked(der: &[u8], pub_key: &PubKey) -> Option<Self> {
        let bytes = import_der(der)?;
        Self::from_slice(&*bytes, pub_key.is_compressed())
    }

    /// `Load` (`core:src/key.cpp:280-292`): [`Key::load_unchecked`], and [`Key::verify_pub_key`] with the caller's random
    /// bytes.
    pub fn load(der: &[u8], pub_key: &PubKey, random: &[u8; 8]) -> Option<Self> {
        Self::load_unchecked(der, pub_key).filter(|key| key.verify_pub_key(pub_key, random))
    }

    /// `VerifyPubKey` (`core:src/key.cpp:238-249`): whether the public key is this key's, by signing with one and verifying
    /// with the other. Core draws the eight random bytes itself.
    pub fn verify_pub_key(&self, pub_key: &PubKey, random: &[u8; 8]) -> bool {
        if pub_key.is_compressed() != self.compressed {
            return false;
        }
        let mut message = b"Bitcoin key verification\n".to_vec();
        message.extend_from_slice(random);
        let hash = hash256(&message);
        self.sign(&hash)
            .is_ok_and(|signature| pub_key.verify(&hash, &signature))
    }

    /// `Sign` (`core:src/key.cpp:210-236`) as it is called everywhere but in tests: a DER signature with the nonce of
    /// RFC 6979, made again with a counter as extra entropy until R is below 2^255, so that it is at most 70 bytes.
    pub fn sign(&self, hash: &[u8; 32]) -> Result<Vec<u8>, SignError> {
        self.sign_with(hash, /* grind */ true, /* test_case */ 0)
    }

    /// `Sign` with every argument (`core:src/key.cpp:210-236`). `test_case` changes the nonce and is only looked at without
    /// `grind`.
    pub fn sign_with(
        &self,
        hash: &[u8; 32],
        grind: bool,
        test_case: u32,
    ) -> Result<Vec<u8>, SignError> {
        let secret = self.curve().ok_or(SignError::Key)?;
        let message = Message::from_digest(*hash);
        let mut signature = if !grind && test_case != 0 {
            ecdsa::sign_with_noncedata(message, &secret.0, &extra_entropy(test_case))
        } else {
            ecdsa::sign(message, &secret.0)
        };
        let mut counter = 0u32;
        while grind && !has_low_r(&signature) {
            // Core's counter wraps; half of all values end the loop.
            counter = counter.wrapping_add(1);
            signature = ecdsa::sign_with_noncedata(message, &secret.0, &extra_entropy(counter));
        }
        // "Additional verification step to prevent using a potentially corrupted signature".
        ecdsa::verify(&signature, message, &secret.0.public_key())
            .map_err(|_| SignError::SelfCheck)?;
        Ok(signature.serialize_der().to_vec())
    }

    /// `SignCompact` (`core:src/key.cpp:251-272`): 65 bytes from which the public key can be recovered, for signed messages.
    pub fn sign_compact(&self, hash: &[u8; 32]) -> Result<[u8; COMPACT_SIGNATURE_SIZE], SignError> {
        let secret = self.curve().ok_or(SignError::Key)?;
        let message = Message::from_digest(*hash);
        let signature = RecoverableSignature::sign_ecdsa_recoverable(message, &secret.0);
        let (recovery_id, compact) = signature.serialize_compact();
        // "Additional verification step to prevent using a potentially corrupted signature".
        let recovered = signature
            .recover(message)
            .map_err(|_| SignError::SelfCheck)?;
        if recovered != secret.0.public_key() {
            return Err(SignError::SelfCheck);
        }
        let header = 27u8
            .saturating_add(recovery_id.to_u8())
            .saturating_add(if self.compressed { 4 } else { 0 });
        let mut out = [header; COMPACT_SIGNATURE_SIZE];
        if let Some(tail) = out.last_chunk_mut::<64>() {
            *tail = compact;
        }
        Ok(out)
    }

    /// `SignSchnorr` (`core:src/key.cpp:274-278`): a BIP340 signature of a 32-byte message.
    ///
    /// * `merkle_root` `None`: with the key itself, for signatures in scripts.
    /// * 32 zero bytes: with the key tweaked as for an output without scripts.
    /// * Otherwise: with the key tweaked by the script tree's Merkle root.
    ///
    /// `aux` is the auxiliary randomness of BIP340; zero bytes are what Core passes when it has none to add
    /// (`core:src/script/sign.cpp:112`).
    pub fn sign_schnorr(
        &self,
        hash: &[u8; 32],
        merkle_root: Option<&[u8; 32]>,
        aux: &[u8; 32],
    ) -> Result<[u8; 64], SignError> {
        self.key_pair(merkle_root)
            .ok_or(SignError::Tweak)?
            .sign_schnorr(hash, aux)
    }

    /// `ComputeKeyPair` (`core:src/key.cpp:349-352`): see [`KeyPair::new`].
    pub fn key_pair(&self, merkle_root: Option<&[u8; 32]>) -> Option<KeyPair> {
        KeyPair::new(self, merkle_root)
    }

    /// `Derive` (`core:src/key.cpp:294-311`): the BIP32 child key and its chain code. `None` for an index that gives no key,
    /// which nobody has found one of, and, where Core asserts, for a key that is not compressed.
    pub fn derive(&self, child: u32, chain_code: &ChainCode) -> Option<(Self, ChainCode)> {
        if !self.compressed {
            return None;
        }
        let mac = if child & HARDENED_FLAG == 0 {
            let pub_key = self.pub_key();
            let (&header, coordinate) = pub_key.as_bytes().split_first()?;
            bip32_hash(&chain_code.0, child, header, coordinate.first_chunk()?)
        } else {
            bip32_hash(&chain_code.0, child, 0, self.data.bytes())
        };
        let (tweak, child_code) = mac.split_first_chunk::<32>()?;
        let child_code = ChainCode(*child_code.first_chunk()?);
        let tweak = Scalar::from_be_bytes(*tweak).ok()?;
        let secret = self.curve()?;
        let child_secret = Scoped(secret.0.add_tweak(&tweak).ok()?);
        let key = Self::from_slice(child_secret.0.as_secret_bytes(), true)?;
        Some((key, child_code))
    }
}

/// A 32-bit counter as the extra entropy of the nonce: little-endian, in the first four of 32 bytes
/// (`core:src/key.cpp:215-216`, `:223`).
fn extra_entropy(counter: u32) -> [u8; 32] {
    let mut out = [0; 32];
    if let Some(head) = out.first_chunk_mut::<4>() {
        *head = counter.to_le_bytes();
    }
    out
}

/// `SigHasLowR` (`core:src/key.cpp:198-208`): whether R is below 2^255.
fn has_low_r(signature: &ecdsa::Signature) -> bool {
    let [first, ..] = signature.serialize_compact();
    first < 0x80
}

/// `ec_seckey_import_der` (`core:src/key.cpp:40-85`): the private key in an OpenSSL DER form. Only the parts before the
/// parameters are read, and those loosely.
fn import_der(der: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
    // Sequence header, and a length in the long form with one or two bytes.
    let rest = der.strip_prefix(&[0x30])?;
    let (&constructor, rest) = rest.split_first()?;
    if constructor & 0x80 == 0 {
        return None;
    }
    let (len, rest) = match constructor & 0x7f {
        1 => {
            let (&len, rest) = rest.split_first()?;
            (usize::from(len), rest)
        }
        2 => {
            let (len, rest) = rest.split_first_chunk::<2>()?;
            (usize::from(u16::from_be_bytes(*len)), rest)
        }
        _ => return None,
    };
    if rest.len() < len {
        return None;
    }
    // Version number 1, and an octet string of up to 32 bytes.
    let rest = rest.strip_prefix(&[0x02, 0x01, 0x01])?;
    let rest = rest.strip_prefix(&[0x04])?;
    let (&octets, rest) = rest.split_first()?;
    let secret = rest.get(..usize::from(octets))?;
    let start = 32usize.checked_sub(secret.len())?;
    let mut out = Zeroizing::new([0; 32]);
    out.get_mut(start..)?.copy_from_slice(secret);
    Some(out)
}

/// `KeyPair` (`core:src/key.h:280-322`, `core:src/key.cpp:423-454`): a private key ready for BIP340 signatures, tweaked or
/// not.
pub struct KeyPair {
    pair: Box<Keypair>,
}

redacted_debug!(KeyPair => "KeyPair");

impl Drop for KeyPair {
    fn drop(&mut self) {
        self.pair.non_secure_erase();
    }
}

impl KeyPair {
    /// The constructor (`core:src/key.cpp:423-438`): `None` for a `merkle_root` is no tweak, 32 zero bytes the tweak of
    /// BIP341 without scripts, and anything else the tweak with that root. `None` where Core's is invalid: a tweak that is
    /// out of range.
    pub fn new(key: &Key, merkle_root: Option<&[u8; 32]>) -> Option<Self> {
        let secret = key.curve()?;
        let mut own = Self {
            pair: Box::new(Keypair::from_secret_key(&secret.0)),
        };
        if let Some(root) = merkle_root {
            let root = (*root != [0; 32]).then_some(root);
            let tweak = Scalar::from_be_bytes(own.x_only_pub_key().tap_tweak_hash(root)).ok()?;
            let mut tweaked = own.pair.add_xonly_tweak(&tweak).ok()?;
            *own.pair = tweaked;
            tweaked.non_secure_erase();
        }
        Some(own)
    }

    /// The pair as libsecp256k1 has it.
    pub(crate) fn curve_pair(&self) -> &Keypair {
        &self.pair
    }

    /// The public key signatures are verified with: the output key of BIP341 when the pair is tweaked.
    pub fn x_only_pub_key(&self) -> XOnlyPubKey {
        let (key, _parity) = self.pair.x_only_public_key();
        XOnlyPubKey(key.to_byte_array())
    }

    /// `SignSchnorr` (`core:src/key.cpp:440-454`): a BIP340 signature of a 32-byte message.
    pub fn sign_schnorr(&self, hash: &[u8; 32], aux: &[u8; 32]) -> Result<[u8; 64], SignError> {
        let signature = schnorr::sign_with_aux_rand(hash, &self.pair, aux);
        let (key, _parity) = self.pair.x_only_public_key();
        let verified = schnorr::verify(&signature, hash, &key);
        let mut bytes = signature.to_byte_array();
        // "Additional verification step to prevent using a potentially corrupted signature".
        if verified.is_err() {
            bytes.zeroize();
            return Err(SignError::SelfCheck);
        }
        Ok(bytes)
    }
}

/// `begin` of `ec_seckey_export_der` for compressed keys (`core:src/key.cpp:106-108`):
/// what comes before the private key.
const DER_BEGIN_COMPRESSED: [u8; 8] = [0x30, 0x81, 0xd3, 0x02, 0x01, 0x01, 0x04, 0x20];

/// `middle` of `ec_seckey_export_der` for compressed keys (`core:src/key.cpp:109-119`):
/// what comes between the private key and the public key: the curve's parameters.
const DER_MIDDLE_COMPRESSED: [u8; 141] = [
    0xa0, 0x81, 0x85, 0x30, 0x81, 0x82, 0x02, 0x01, 0x01, 0x30, 0x2c, 0x06, 0x07, 0x2a, 0x86, 0x48,
    0xce, 0x3d, 0x01, 0x01, 0x02, 0x21, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xfe, 0xff, 0xff, 0xfc, 0x2f, 0x30, 0x06, 0x04, 0x01, 0x00, 0x04, 0x01, 0x07, 0x04,
    0x21, 0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87,
    0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8,
    0x17, 0x98, 0x02, 0x21, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e,
    0x8c, 0xd0, 0x36, 0x41, 0x41, 0x02, 0x01, 0x01, 0xa1, 0x24, 0x03, 0x22, 0x00,
];

/// `begin` of `ec_seckey_export_der` for uncompressed keys (`core:src/key.cpp:130-132`):
/// what comes before the private key.
const DER_BEGIN: [u8; 9] = [0x30, 0x82, 0x01, 0x13, 0x02, 0x01, 0x01, 0x04, 0x20];

/// `middle` of `ec_seckey_export_der` for uncompressed keys (`core:src/key.cpp:133-145`):
/// what comes between the private key and the public key: the curve's parameters.
const DER_MIDDLE: [u8; 173] = [
    0xa0, 0x81, 0xa5, 0x30, 0x81, 0xa2, 0x02, 0x01, 0x01, 0x30, 0x2c, 0x06, 0x07, 0x2a, 0x86, 0x48,
    0xce, 0x3d, 0x01, 0x01, 0x02, 0x21, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xfe, 0xff, 0xff, 0xfc, 0x2f, 0x30, 0x06, 0x04, 0x01, 0x00, 0x04, 0x01, 0x07, 0x04,
    0x41, 0x04, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87,
    0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8,
    0x17, 0x98, 0x48, 0x3a, 0xda, 0x77, 0x26, 0xa3, 0xc4, 0x65, 0x5d, 0xa4, 0xfb, 0xfc, 0x0e, 0x11,
    0x08, 0xa8, 0xfd, 0x17, 0xb4, 0x48, 0xa6, 0x85, 0x54, 0x19, 0x9c, 0x47, 0xd0, 0x8f, 0xfb, 0x10,
    0xd4, 0xb8, 0x02, 0x21, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e,
    0x8c, 0xd0, 0x36, 0x41, 0x41, 0x02, 0x01, 0x01, 0xa1, 0x44, 0x03, 0x42, 0x00,
];
