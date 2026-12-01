//! Public keys: `CPubKey`, `XOnlyPubKey` and `CKeyID` (`core:src/pubkey.h`, `core:src/pubkey.cpp`).

use std::cmp::Ordering;

use secp256k1::ecdsa::{RecoverableSignature, RecoveryId};
use secp256k1::{Message, Parity, PublicKey, Scalar, XOnlyPublicKey, schnorr};

use crate::ecdsa_der::parse_der_lax;
use crate::hash::{HashWriter, hash160, hash256};
use crate::secret::redacted_debug;
use crate::serialize::{DeserializeError, Reader, Sink, write_bytes};

/// `CPubKey::SIZE` (`core:src/pubkey.h:45`): the bytes of an uncompressed key.
pub const SIZE: usize = 65;

/// `CPubKey::COMPRESSED_SIZE` (`core:src/pubkey.h:46`).
pub const COMPRESSED_SIZE: usize = 33;

/// `CPubKey::SIGNATURE_SIZE` (`core:src/pubkey.h:47`): the longest DER signature Core makes room for.
pub const SIGNATURE_SIZE: usize = 72;

/// `CPubKey::COMPACT_SIGNATURE_SIZE` (`core:src/pubkey.h:48`).
pub const COMPACT_SIGNATURE_SIZE: usize = 65;

/// `KeyFingerprint` (`core:src/pubkey.h:22`): the first four bytes of a key's identifier.
pub type KeyFingerprint = [u8; 4];

/// The header byte of an invalid key, as `Invalidate` sets it (`core:src/pubkey.h:76-79`).
const INVALID_HEADER: u8 = 0xff;

/// `CKeyID` (`core:src/pubkey.h:25-36`): the [`hash160`] of a public key's bytes.
///
/// The order is that of the bytes, as `uint160`'s comparison (`core:src/uint256.h:68`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct KeyId(pub [u8; 20]);

impl KeyId {
    /// `fingerprint` (`core:src/pubkey.h:30-35`).
    pub fn fingerprint(&self) -> KeyFingerprint {
        let [a, b, c, d, ..] = self.0;
        [a, b, c, d]
    }
}

/// A public key as its bytes: `CPubKey` (`core:src/pubkey.h:39-230`).
///
/// Three levels, as in Core:
///
/// * [`PubKey::is_valid`]: the first byte says the length that the bytes have. Nothing else is looked at, so this is
///   true of points that are not on the curve, and of hybrid keys (first byte 6 or 7).
/// * [`PubKey::is_valid_non_hybrid`]: and the first byte is 2, 3 or 4.
/// * [`PubKey::is_fully_valid`]: and libsecp256k1 can read it. It reads hybrid keys too.
///
/// A key that is not valid has no bytes.
#[derive(Clone, Copy)]
pub struct PubKey {
    bytes: [u8; SIZE],
}

impl PubKey {
    /// An invalid key, the default `CPubKey` (`core:src/pubkey.h:88-91`).
    pub const INVALID: Self = {
        let mut bytes = [0; SIZE];
        bytes[0] = INVALID_HEADER;
        Self { bytes }
    };

    /// `GetLen` (`core:src/pubkey.h:66-73`): the length a first byte calls for, 0 when it is none of a public key's.
    const fn len_of(header: u8) -> usize {
        match header {
            2 | 3 => COMPRESSED_SIZE,
            4 | 6 | 7 => SIZE,
            _ => 0,
        }
    }

    /// `ValidSize` (`core:src/pubkey.h:83-85`): whether the bytes have the length their first byte calls for.
    pub fn valid_size(bytes: &[u8]) -> bool {
        bytes
            .first()
            .is_some_and(|&header| Self::len_of(header) == bytes.len())
    }

    /// `Set` (`core:src/pubkey.h:94-102`): the key with these bytes, [`PubKey::INVALID`] when they have not the length
    /// their first byte calls for.
    pub fn from_slice(bytes: &[u8]) -> Self {
        let mut key = Self::INVALID;
        if Self::valid_size(bytes)
            && let Some(head) = key.bytes.get_mut(..bytes.len())
        {
            head.copy_from_slice(bytes);
        }
        key
    }

    fn header(&self) -> u8 {
        let [header, ..] = self.bytes;
        header
    }

    /// `size` (`core:src/pubkey.h:118`): 33, 65, or 0 for an invalid key.
    pub fn size(&self) -> usize {
        Self::len_of(self.header())
    }

    /// The bytes; none for an invalid key.
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.size()).unwrap_or_default()
    }

    /// `GetID` (`core:src/pubkey.h:166-169`).
    pub fn id(&self) -> KeyId {
        KeyId(hash160(self.as_bytes()))
    }

    /// `GetHash` (`core:src/pubkey.h:172-175`).
    pub fn hash(&self) -> [u8; 32] {
        hash256(self.as_bytes())
    }

    /// `IsValid` (`core:src/pubkey.h:191-194`).
    pub fn is_valid(&self) -> bool {
        self.size() > 0
    }

    /// `IsValidNonHybrid` (`core:src/pubkey.h:197-200`).
    pub fn is_valid_non_hybrid(&self) -> bool {
        matches!(self.header(), 2..=4)
    }

    /// `IsFullyValid` (`core:src/pubkey.cpp:320-325`).
    pub fn is_fully_valid(&self) -> bool {
        self.parse().is_some()
    }

    /// `IsCompressed` (`core:src/pubkey.h:206-209`).
    pub fn is_compressed(&self) -> bool {
        self.size() == COMPRESSED_SIZE
    }

    /// The point, when libsecp256k1 can read it (`secp256k1_ec_pubkey_parse`).
    pub(crate) fn parse(&self) -> Option<PublicKey> {
        PublicKey::from_slice(self.as_bytes()).ok()
    }

    pub(crate) fn from_point(point: &PublicKey, compressed: bool) -> Self {
        if compressed {
            Self::from_slice(&point.serialize())
        } else {
            Self::from_slice(&point.serialize_uncompressed())
        }
    }

    /// `Verify` (`core:src/pubkey.cpp:283-298`): an ECDSA signature, read as laxly as Core reads it and with its S made
    /// low first. False when the key is not fully valid.
    pub fn verify(&self, hash: &[u8; 32], signature: &[u8]) -> bool {
        let Some(point) = self.parse() else {
            return false;
        };
        let Some(mut signature) = parse_der_lax(signature) else {
            return false;
        };
        signature.normalize_s();
        secp256k1::ecdsa::verify(&signature, Message::from_digest(*hash), &point).is_ok()
    }

    /// `RecoverCompact` (`core:src/pubkey.cpp:300-318`): the key that made a signature of `Key::sign_compact`. `None`
    /// where Core answers false.
    pub fn recover_compact(hash: &[u8; 32], signature: &[u8]) -> Option<Self> {
        let (&header, compact) = signature.split_first()?;
        if signature.len() != COMPACT_SIGNATURE_SIZE {
            return None;
        }
        // `(vchSig[0] - 27) & 3` and `& 4` of an `int`: the low bits are those of the wrapped byte.
        let flags = header.wrapping_sub(27);
        let parsed =
            RecoverableSignature::from_compact(compact, RecoveryId::from_u8_masked(flags)).ok()?;
        let point = parsed.recover(Message::from_digest(*hash)).ok()?;
        Some(Self::from_point(&point, flags & 4 != 0))
    }

    /// `Decompress` (`core:src/pubkey.cpp:327-339`): the same point in 65 bytes. `None`, where Core answers false, when
    /// the key is not fully valid.
    pub fn decompress(&self) -> Option<Self> {
        self.parse()
            .map(|point| Self::from_point(&point, /* compressed */ false))
    }

    /// `CheckLowS` (`core:src/pubkey.cpp:423-429`).
    pub fn check_low_s(signature: &[u8]) -> bool {
        crate::ecdsa_der::check_low_s(signature)
    }

    /// `Serialize` (`core:src/pubkey.h:142-148`): as a byte vector.
    pub fn serialize(&self, sink: &mut impl Sink) {
        write_bytes(sink, self.as_bytes());
    }

    /// `Unserialize` (`core:src/pubkey.h:149-163`). A vector that is not a key's is read whole and answered with
    /// [`PubKey::INVALID`].
    pub fn unserialize(reader: &mut Reader<'_>) -> Result<Self, DeserializeError> {
        Ok(Self::from_slice(&reader.bytes()?))
    }
}

impl Default for PubKey {
    fn default() -> Self {
        Self::INVALID
    }
}

impl PartialEq for PubKey {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for PubKey {}

impl std::hash::Hash for PubKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.as_bytes().hash(state);
    }
}

/// `operator<` (`core:src/pubkey.h:130-139`): the first byte, and then the rest. An invalid key's first byte is 0xff.
impl Ord for PubKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.header()
            .cmp(&other.header())
            .then_with(|| self.as_bytes().cmp(other.as_bytes()))
    }
}

impl PartialOrd for PubKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// A public key as its X coordinate: `XOnlyPubKey` (`core:src/pubkey.h:232-311`). Any 32 bytes are one;
/// [`XOnlyPubKey::is_fully_valid`] says whether a point has that coordinate.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct XOnlyPubKey(pub [u8; 32]);

impl XOnlyPubKey {
    /// `NUMS_H` (`core:src/pubkey.cpp:187-198`): the point of BIP341 that nobody knows the logarithm of. It is the hash of
    /// the generator's uncompressed encoding, which happens to be a point's coordinate.
    pub const NUMS_H: Self = Self([
        0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9, 0x7a,
        0x5e, 0x07, 0x8a, 0x5a, 0x0f, 0x28, 0xec, 0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80,
        0x3a, 0xc0,
    ]);

    /// `XOnlyPubKey(const CPubKey&)` (`core:src/pubkey.h:262`): the X coordinate of a key, as its bytes say it. `None` for
    /// an invalid key, which has none.
    pub fn from_pub_key(key: &PubKey) -> Option<Self> {
        key.as_bytes()
            .get(1..)?
            .first_chunk()
            .map(|coordinate| Self(*coordinate))
    }

    /// `IsNull` (`core:src/pubkey.h:256`): whether all bytes are zero. Not whether it is valid.
    pub fn is_null(&self) -> bool {
        self.0 == [0; 32]
    }

    fn parse(&self) -> Option<XOnlyPublicKey> {
        XOnlyPublicKey::from_byte_array(self.0).ok()
    }

    /// `IsFullyValid` (`core:src/pubkey.cpp:230-234`).
    pub fn is_fully_valid(&self) -> bool {
        self.parse().is_some()
    }

    /// `VerifySchnorr` (`core:src/pubkey.cpp:236-242`): a BIP340 signature of a 32-byte message. False when the key is not
    /// fully valid.
    pub fn verify_schnorr(&self, message: &[u8; 32], signature: &[u8; 64]) -> bool {
        self.parse().is_some_and(|key| {
            let signature = schnorr::Signature::from_byte_array(*signature);
            schnorr::verify(&signature, message, &key).is_ok()
        })
    }

    /// `ComputeTapTweakHash` (`core:src/pubkey.cpp:246-255`): `H_TapTweak(key)` without a Merkle root, and
    /// `H_TapTweak(key || root)` with one.
    pub fn tap_tweak_hash(&self, merkle_root: Option<&[u8; 32]>) -> [u8; 32] {
        let mut hasher = HashWriter::tagged("TapTweak");
        hasher.put(&self.0);
        if let Some(root) = merkle_root {
            hasher.put(root);
        }
        hasher.get_sha256()
    }

    /// `CheckTapTweak` (`core:src/pubkey.cpp:257-263`): whether this is the output key for an internal key, a Merkle root
    /// and the parity of its Y coordinate.
    pub fn check_tap_tweak(&self, internal: &Self, merkle_root: &[u8; 32], parity: bool) -> bool {
        let (Some(internal_key), Some(output_key)) = (internal.parse(), self.parse()) else {
            return false;
        };
        let Ok(tweak) = Scalar::from_be_bytes(internal.tap_tweak_hash(Some(merkle_root))) else {
            return false;
        };
        let parity = if parity { Parity::Odd } else { Parity::Even };
        internal_key.tweak_add_check(&output_key, parity, tweak)
    }

    /// `CreateTapTweak` (`core:src/pubkey.cpp:265-280`): the output key with this as its internal key, and whether its Y
    /// coordinate is odd. `None` when this is not a point, and for a tweak out of range, which no one can find.
    pub fn create_tap_tweak(&self, merkle_root: Option<&[u8; 32]>) -> Option<(Self, bool)> {
        let tweak = Scalar::from_be_bytes(self.tap_tweak_hash(merkle_root)).ok()?;
        let (output, parity) = self.parse()?.add_tweak(&tweak).ok()?;
        Some((Self(output.to_byte_array()), parity == Parity::Odd))
    }

    /// `GetCPubKeys` (`core:src/pubkey.cpp:200-212`): the two compressed keys with this coordinate, the even one first.
    pub fn pub_keys(&self) -> [PubKey; 2] {
        [2, 3].map(|header| {
            let mut bytes = [0; COMPRESSED_SIZE];
            let [first, coordinate @ ..] = &mut bytes;
            *first = header;
            coordinate.copy_from_slice(&self.0);
            PubKey::from_slice(&bytes)
        })
    }

    /// `GetKeyIDs` (`core:src/pubkey.cpp:214-221`): the identifiers of [`XOnlyPubKey::pub_keys`].
    pub fn key_ids(&self) -> [KeyId; 2] {
        self.pub_keys().map(|key| key.id())
    }

    /// `GetEvenCorrespondingCPubKey` (`core:src/pubkey.cpp:223-228`).
    pub fn even_pub_key(&self) -> PubKey {
        let [even, _] = self.pub_keys();
        even
    }
}

redacted_debug! {
    KeyId => "KeyId",
    PubKey => "PubKey",
    XOnlyPubKey => "XOnlyPubKey",
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_follows_the_header() {
        for header in 0..=255u8 {
            let expected = match header {
                2 | 3 => 33,
                4 | 6 | 7 => 65,
                _ => 0,
            };
            for len in [0usize, 1, 32, 33, 34, 64, 65, 66] {
                let mut bytes = vec![1; len];
                if let Some(first) = bytes.first_mut() {
                    *first = header;
                }
                let key = PubKey::from_slice(&bytes);
                let valid = len == expected && len != 0;
                assert_eq!(key.is_valid(), valid, "{header} {len}");
                assert_eq!(key.size(), if valid { len } else { 0 });
                assert_eq!(key.as_bytes(), if valid { &bytes[..] } else { &[] });
                assert_eq!(key.is_compressed(), valid && len == 33);
                assert_eq!(
                    key.is_valid_non_hybrid(),
                    valid && header != 6 && header != 7
                );
            }
        }
    }

    #[test]
    fn order_is_by_header_then_bytes_with_invalid_last() {
        let a = XOnlyPubKey([1; 32]).pub_keys();
        let b = XOnlyPubKey([2; 32]).pub_keys();
        let mut keys = [PubKey::INVALID, b[1], a[1], b[0], a[0]];
        keys.sort();
        assert_eq!(keys, [a[0], b[0], a[1], b[1], PubKey::INVALID]);
        assert_eq!(PubKey::default(), PubKey::from_slice(&[]));
    }

    #[test]
    fn debug_shows_nothing() {
        let key = XOnlyPubKey([0xab; 32]);
        assert_eq!(format!("{key:?}"), "XOnlyPubKey(<redacted>)");
        assert_eq!(
            format!("{:?}", key.pub_keys()),
            "[PubKey(<redacted>), PubKey(<redacted>)]"
        );
        assert_eq!(
            format!("{:?}", key.even_pub_key().id()),
            "KeyId(<redacted>)"
        );
    }
}
