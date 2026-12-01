//! BIP32: chain codes, extended keys and key origins (`core:src/key.h:232-261`, `core:src/pubkey.h:341-379`,
//! `core:src/script/keyorigin.h`).
//!
//! An extended public key is as sensitive as a private key in this project (`spec/06-security.md` SE-001): it gives every
//! address of its tree, and together with one private key below it, its private key.

use std::cmp::Ordering;

use secp256k1::Scalar;
use zeroize::{Zeroize, Zeroizing};

use crate::hash::{bip32_hash, hmac_sha512};
use crate::key::Key;
use crate::pubkey::{COMPRESSED_SIZE, KeyFingerprint, PubKey};
use crate::secret::{SecretBytes, redacted_debug};
use crate::serialize::{DeserializeError, Reader, Sink, write_length};

/// `BIP32_HARDENED_FLAG` (`core:src/util/bip32.h:17`): the bit of a child number that makes it hardened.
pub const HARDENED_FLAG: u32 = 0x8000_0000;

/// `BIP32_EXTKEY_SIZE` (`core:src/pubkey.h:19`).
pub const EXTKEY_SIZE: usize = 74;

/// `BIP32_EXTKEY_WITH_VERSION_SIZE` (`core:src/pubkey.h:20`).
pub const EXTKEY_WITH_VERSION_SIZE: usize = 78;

/// `ChainCode` (`core:src/hash.h:23-29`): 32 bytes that are wiped when dropped, as Core's are.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ChainCode(pub [u8; 32]);

impl Drop for ChainCode {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// An extended public key: `CExtPubKey` (`core:src/pubkey.h:342-379`).
#[derive(Clone)]
pub struct ExtPubKey {
    /// The version bytes a key had in PSBT (`core:src/pubkey.h:343`). Not compared, and not part of [`ExtPubKey::encode`].
    pub version: [u8; 4],
    /// How many derivations below the master key.
    pub depth: u8,
    /// The fingerprint of the parent key, 0 for a master key.
    pub fingerprint: KeyFingerprint,
    /// The child number this key was derived with, 0 for a master key.
    pub child: u32,
    /// The chain code.
    pub chain_code: ChainCode,
    /// The key. Core's may be the invalid key; [`ExtPubKey::decode`] answers `None` instead.
    pub pub_key: PubKey,
}

impl PartialEq for ExtPubKey {
    /// `operator==` (`core:src/pubkey.h:350-357`): everything but the version.
    fn eq(&self, other: &Self) -> bool {
        self.depth == other.depth
            && self.fingerprint == other.fingerprint
            && self.child == other.child
            && self.chain_code == other.chain_code
            && self.pub_key == other.pub_key
    }
}

impl Eq for ExtPubKey {}

impl ExtPubKey {
    /// `operator<` (`core:src/pubkey.h:359-367`): by key and then by chain code. Keys that differ only in their depth,
    /// fingerprint or child number are neither less nor greater, and not equal either, so this is not `Ord`.
    pub fn compare(&self, other: &Self) -> Ordering {
        self.pub_key
            .cmp(&other.pub_key)
            .then_with(|| self.chain_code.cmp(&other.chain_code))
    }

    /// `id_key_fingerprint` (`core:src/pubkey.h:369-372`): this key's own fingerprint.
    pub fn id_key_fingerprint(&self) -> KeyFingerprint {
        self.pub_key.id().fingerprint()
    }

    /// `Encode` (`core:src/pubkey.cpp:385-392`). `None`, where Core asserts, for a key that is not compressed.
    pub fn encode(&self) -> Option<[u8; EXTKEY_SIZE]> {
        let key: &[u8; COMPRESSED_SIZE] = self.pub_key.as_bytes().try_into().ok()?;
        encode(
            self.depth,
            &self.fingerprint,
            self.child,
            &self.chain_code,
            key,
        )
        .map(|bytes| *bytes)
    }

    /// `Decode` (`core:src/pubkey.cpp:394-401`). `None` where Core sets the invalid key: for bytes of a key that is not
    /// fully valid, and for a master key (depth 0) with a child number or a parent's fingerprint.
    pub fn decode(code: &[u8; EXTKEY_SIZE]) -> Option<Self> {
        let parts = Parts::of(code)?;
        let pub_key = PubKey::from_slice(parts.key);
        if !parts.is_consistent() || !pub_key.is_fully_valid() {
            return None;
        }
        Some(Self {
            version: [0; 4],
            depth: parts.depth,
            fingerprint: parts.fingerprint,
            child: parts.child,
            chain_code: parts.chain_code,
            pub_key,
        })
    }

    /// `EncodeWithVersion` (`core:src/pubkey.cpp:403-407`).
    pub fn encode_with_version(&self) -> Option<[u8; EXTKEY_WITH_VERSION_SIZE]> {
        let mut out = [0; EXTKEY_WITH_VERSION_SIZE];
        let (version, code) = out.split_first_chunk_mut::<4>()?;
        *version = self.version;
        code.copy_from_slice(&self.encode()?);
        Some(out)
    }

    /// `DecodeWithVersion` (`core:src/pubkey.cpp:409-413`). Any version is accepted.
    pub fn decode_with_version(code: &[u8; EXTKEY_WITH_VERSION_SIZE]) -> Option<Self> {
        let (version, code) = code.split_first_chunk::<4>()?;
        let mut key = Self::decode(code.first_chunk()?)?;
        key.version = *version;
        Some(key)
    }

    /// `Derive` (`core:src/pubkey.cpp:415-421`). `None` at depth 255, and for an index that gives no key; and, where Core
    /// asserts, for a hardened index or a key that is not compressed.
    pub fn derive(&self, child: u32) -> Option<Self> {
        self.derive_with_tweak(child).map(|(key, _tweak)| key)
    }

    /// `Derive` with `bip32_tweak_out` (`core:src/pubkey.cpp:415-421`): the child and the number its key differs by.
    pub fn derive_with_tweak(&self, child: u32) -> Option<(Self, [u8; 32])> {
        let depth = self.depth.checked_add(1)?;
        let (pub_key, chain_code, tweak) = self.pub_key.derive(child, &self.chain_code)?;
        let key = Self {
            version: self.version,
            depth,
            fingerprint: self.id_key_fingerprint(),
            child,
            chain_code,
            pub_key,
        };
        Some((key, tweak))
    }
}

impl PubKey {
    /// `CPubKey::Derive` (`core:src/pubkey.cpp:341-363`): the child key, its chain code and its tweak. `None` where Core
    /// answers false, and, where it asserts, for a hardened index or a key that is not compressed.
    pub fn derive(
        &self,
        child: u32,
        chain_code: &ChainCode,
    ) -> Option<(Self, ChainCode, [u8; 32])> {
        if child & HARDENED_FLAG != 0 || !self.is_compressed() {
            return None;
        }
        let (&header, coordinate) = self.as_bytes().split_first()?;
        let mac = bip32_hash(&chain_code.0, child, header, coordinate.first_chunk()?);
        let (tweak, child_code) = mac.split_first_chunk::<32>()?;
        let child_code = ChainCode(*child_code.first_chunk()?);
        let point = self.parse()?;
        let scalar = Scalar::from_be_bytes(*tweak).ok()?;
        let derived = point.add_exp_tweak(&scalar).ok()?;
        Some((
            Self::from_point(&derived, /* compressed */ true),
            child_code,
            *tweak,
        ))
    }
}

/// An extended private key: `CExtKey` (`core:src/key.h:232-261`).
#[derive(Clone, PartialEq, Eq)]
pub struct ExtKey {
    /// How many derivations below the master key.
    pub depth: u8,
    /// The fingerprint of the parent key, 0 for a master key.
    pub fingerprint: KeyFingerprint,
    /// The child number this key was derived with, 0 for a master key.
    pub child: u32,
    /// The chain code.
    pub chain_code: ChainCode,
    /// The key. Core's may be the invalid key; what makes an `ExtKey` answers `None` instead.
    pub key: Key,
}

impl ExtKey {
    /// `CExtKey(const CExtPubKey&, const CKey&)` (`core:src/key.h:249`): the private form of an extended public key, for
    /// the key that belongs to it. Whether it does is not checked.
    pub fn from_ext_pub_key(public: &ExtPubKey, key: Key) -> Self {
        Self {
            depth: public.depth,
            fingerprint: public.fingerprint,
            child: public.child,
            chain_code: public.chain_code.clone(),
            key,
        }
    }

    /// `SetSeed` (`core:src/key.cpp:381-392`): the master key of a seed. `None`, where Core asserts, for a seed that has not
    /// 16 to 64 bytes; and for one that gives no key, which nobody has found.
    pub fn from_seed(seed: &[u8]) -> Option<Self> {
        if !(16..=64).contains(&seed.len()) {
            return None;
        }
        let mac = hmac_sha512(b"Bitcoin seed", &[seed]);
        let (key, chain_code) = mac.split_first_chunk::<32>()?;
        Some(Self {
            depth: 0,
            fingerprint: [0; 4],
            child: 0,
            chain_code: ChainCode(*chain_code.first_chunk()?),
            key: Key::from_slice(key, true)?,
        })
    }

    /// `id_key_fingerprint` (`core:src/key.h:251-254`): this key's own fingerprint.
    pub fn id_key_fingerprint(&self) -> KeyFingerprint {
        self.key.pub_key().id().fingerprint()
    }

    /// `Encode` (`core:src/key.cpp:404-412`), in a buffer that is wiped when dropped.
    pub fn encode(&self) -> SecretBytes {
        let mut key = Zeroizing::new([0; COMPRESSED_SIZE]);
        if let Some(tail) = key.last_chunk_mut::<32>() {
            *tail = *self.key.expose_secret();
        }
        let code = encode(
            self.depth,
            &self.fingerprint,
            self.child,
            &self.chain_code,
            &key,
        );
        SecretBytes::new(code.map(|bytes| bytes.to_vec()).unwrap_or_default())
    }

    /// `Decode` (`core:src/key.cpp:414-421`). `None` where Core sets the invalid key: for 32 bytes that are not a key, a
    /// byte before them that is not zero, and a master key (depth 0) with a child number or a parent's fingerprint.
    pub fn decode(code: &[u8; EXTKEY_SIZE]) -> Option<Self> {
        let parts = Parts::of(code)?;
        let (&zero, key) = parts.key.split_first()?;
        if !parts.is_consistent() || zero != 0 {
            return None;
        }
        Some(Self {
            depth: parts.depth,
            fingerprint: parts.fingerprint,
            child: parts.child,
            chain_code: parts.chain_code,
            key: Key::from_slice(key, true)?,
        })
    }

    /// `Derive` (`core:src/key.cpp:361-367`). `None` at depth 255, for an index that gives no key, and, where Core asserts,
    /// for a key that is not compressed.
    pub fn derive(&self, child: u32) -> Option<Self> {
        let depth = self.depth.checked_add(1)?;
        let (key, chain_code) = self.key.derive(child, &self.chain_code)?;
        Some(Self {
            depth,
            fingerprint: self.id_key_fingerprint(),
            child,
            chain_code,
            key,
        })
    }

    /// `Neuter` (`core:src/key.cpp:394-402`): the public form.
    pub fn neuter(&self) -> ExtPubKey {
        ExtPubKey {
            version: [0; 4],
            depth: self.depth,
            fingerprint: self.fingerprint,
            child: self.child,
            chain_code: self.chain_code.clone(),
            pub_key: self.key.pub_key(),
        }
    }
}

/// `DeriveExtKey` (`core:src/key.cpp:369-379`): the descendant at a path, and its origin.
pub fn derive_ext_key(ext_key: &ExtKey, path: &[u32]) -> Option<(ExtKey, KeyOriginInfo)> {
    let mut descendant = ext_key.clone();
    for &child in path {
        descendant = descendant.derive(child)?;
    }
    let origin = KeyOriginInfo {
        fingerprint: ext_key.id_key_fingerprint(),
        path: path.to_vec(),
    };
    Some((descendant, origin))
}

/// The common layout of the two encodings: depth, fingerprint, child number, chain code, 33 bytes of key.
fn encode(
    depth: u8,
    fingerprint: &KeyFingerprint,
    child: u32,
    chain_code: &ChainCode,
    key: &[u8; COMPRESSED_SIZE],
) -> Option<Zeroizing<[u8; EXTKEY_SIZE]>> {
    let mut out = Zeroizing::new([0; EXTKEY_SIZE]);
    let (first, rest) = out.split_first_mut()?;
    *first = depth;
    let (head, rest) = rest.split_first_chunk_mut::<4>()?;
    *head = *fingerprint;
    let (head, rest) = rest.split_first_chunk_mut::<4>()?;
    *head = child.to_be_bytes();
    let (head, rest) = rest.split_first_chunk_mut::<32>()?;
    *head = chain_code.0;
    rest.copy_from_slice(key);
    Some(out)
}

/// The parts of an encoded key.
struct Parts<'a> {
    depth: u8,
    fingerprint: KeyFingerprint,
    child: u32,
    chain_code: ChainCode,
    key: &'a [u8; COMPRESSED_SIZE],
}

impl<'a> Parts<'a> {
    fn of(code: &'a [u8; EXTKEY_SIZE]) -> Option<Self> {
        let (&depth, rest) = code.split_first()?;
        let (fingerprint, rest) = rest.split_first_chunk::<4>()?;
        let (child, rest) = rest.split_first_chunk::<4>()?;
        let (chain_code, key) = rest.split_first_chunk::<32>()?;
        Some(Self {
            depth,
            fingerprint: *fingerprint,
            child: u32::from_be_bytes(*child),
            chain_code: ChainCode(*chain_code),
            key: key.try_into().ok()?,
        })
    }

    /// A master key has no parent and no child number (`core:src/key.cpp:420`, `core:src/pubkey.cpp:400`).
    fn is_consistent(&self) -> bool {
        self.depth != 0 || (self.child == 0 && self.fingerprint == [0; 4])
    }
}

/// Where a key comes from: `KeyOriginInfo` (`core:src/script/keyorigin.h:12-42`).
#[derive(Clone, PartialEq, Eq, Hash, Default)]
pub struct KeyOriginInfo {
    /// The fingerprint of the key at the root of the path.
    pub fingerprint: KeyFingerprint,
    /// The child numbers from there.
    pub path: Vec<u32>,
}

impl Ord for KeyOriginInfo {
    /// `operator<` (`core:src/script/keyorigin.h:19-33`): by fingerprint, then the shorter path, then the path.
    fn cmp(&self, other: &Self) -> Ordering {
        self.fingerprint
            .cmp(&other.fingerprint)
            .then_with(|| self.path.len().cmp(&other.path.len()))
            .then_with(|| self.path.cmp(&other.path))
    }
}

impl PartialOrd for KeyOriginInfo {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl KeyOriginInfo {
    /// The serialization (`core:src/script/keyorigin.h:35`): the fingerprint, and the path as a vector.
    pub fn serialize(&self, sink: &mut impl Sink) {
        sink.put(&self.fingerprint);
        write_length(sink, self.path.len());
        for child in &self.path {
            sink.put(&child.to_le_bytes());
        }
    }

    /// Reads what [`KeyOriginInfo::serialize`] writes.
    pub fn unserialize(reader: &mut Reader<'_>) -> Result<Self, DeserializeError> {
        Ok(Self {
            fingerprint: reader.array()?,
            path: reader.vector(Reader::u32)?,
        })
    }
}

redacted_debug! {
    ChainCode => "ChainCode",
    ExtPubKey => "ExtPubKey",
    ExtKey => "ExtKey",
    KeyOriginInfo => "KeyOriginInfo",
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_origin_order_and_round_trip() {
        let origin = |first: u8, path: &[u32]| KeyOriginInfo {
            fingerprint: [first, 0, 0, 0],
            path: path.to_vec(),
        };
        let sorted = [
            origin(1, &[]),
            origin(1, &[9]),
            origin(1, &[1, 1]),
            origin(1, &[1, 2]),
            origin(2, &[]),
        ];
        let mut shuffled = sorted.clone();
        shuffled.reverse();
        shuffled.sort();
        assert!(shuffled == sorted);
        for value in &sorted {
            let mut bytes = Vec::new();
            value.serialize(&mut bytes);
            let mut reader = Reader::new(&bytes);
            assert!(KeyOriginInfo::unserialize(&mut reader).as_ref() == Ok(value));
            assert!(reader.is_empty());
        }
    }

    #[test]
    fn seed_length_is_bounded() {
        for len in 0..80usize {
            assert_eq!(
                ExtKey::from_seed(&vec![7; len]).is_some(),
                (16..=64).contains(&len),
                "{len}"
            );
        }
    }

    #[test]
    fn debug_shows_nothing() {
        let key = ExtKey::from_seed(&[0xab; 32]).unwrap();
        assert_eq!(format!("{key:?}"), "ExtKey(<redacted>)");
        assert_eq!(format!("{:?}", key.neuter()), "ExtPubKey(<redacted>)");
        assert_eq!(format!("{:?}", key.chain_code), "ChainCode(<redacted>)");
        let (_, origin) = derive_ext_key(&key, &[1]).unwrap();
        assert_eq!(format!("{origin:?}"), "KeyOriginInfo(<redacted>)");
    }
}
