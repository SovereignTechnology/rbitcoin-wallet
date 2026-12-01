//! The hashes Core computes: `Hash`, `Hash160`, `HashWriter`, `TaggedHash`, `BIP32Hash`.

use bitcoin_hashes::{
    HashEngine as _, HmacEngine, hash160 as hash160_impl, ripemd160 as ripemd160_impl,
    sha256 as sha256_impl, sha512,
};
use zeroize::Zeroizing;

use crate::serialize::Sink;

/// One SHA-256: `CSHA256` (`core:src/crypto/sha256.cpp`), and `SHA256Uint256` (`core:src/hash.cpp:78-83`).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    sha256_impl::Hash::hash(data).to_byte_array()
}

/// Double SHA-256: `Hash` (`core:src/hash.h:83-88`), the hash of transactions and of base58 checksums.
pub fn hash256(data: &[u8]) -> [u8; 32] {
    sha256_impl::Hash::hash(data).hash_again().to_byte_array()
}

/// RIPEMD-160 of SHA-256: `Hash160` (`core:src/hash.h:100-105`), the hash of keys and scripts in addresses.
pub fn hash160(data: &[u8]) -> [u8; 20] {
    hash160_impl::Hash::hash(data).to_byte_array()
}

/// One RIPEMD-160: `RIPEMD160` (`core:src/hash.h:229-235`). Of the program of a P2WSH output it is the `CScriptID` of the
/// witness script, as that program is the script's SHA-256.
pub fn ripemd160(data: &[u8]) -> [u8; 20] {
    ripemd160_impl::Hash::hash(data).to_byte_array()
}

/// `HashWriter` (`core:src/hash.h:108-154`): a stream that hashes what is written to it.
#[derive(Clone)]
pub struct HashWriter(sha256_impl::HashEngine);

impl HashWriter {
    /// An empty writer.
    pub fn new() -> Self {
        Self(sha256_impl::HashEngine::new())
    }

    /// `TaggedHash` (`core:src/hash.cpp:85-92`): a writer that has been given the SHA-256 of the tag, twice. Its
    /// [`HashWriter::get_sha256`] is the tagged hash of BIP340.
    pub fn tagged(tag: &str) -> Self {
        let tag_hash = sha256(tag.as_bytes());
        let mut writer = Self::new();
        writer.put(&tag_hash);
        writer.put(&tag_hash);
        writer
    }

    /// `GetHash` (`core:src/hash.h:123-128`): the double SHA-256 of what was written.
    pub fn get_hash(self) -> [u8; 32] {
        self.0.finalize().hash_again().to_byte_array()
    }

    /// `GetSHA256` (`core:src/hash.h:134-138`): the single SHA-256 of what was written.
    pub fn get_sha256(self) -> [u8; 32] {
        self.0.finalize().to_byte_array()
    }
}

impl Default for HashWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl Sink for HashWriter {
    fn put(&mut self, bytes: &[u8]) {
        self.0.input(bytes);
    }
}

/// HMAC-SHA512, its result wiped when dropped (`CHMAC_SHA512`, `core:src/crypto/hmac_sha512.cpp`).
pub(crate) fn hmac_sha512(key: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; 64]> {
    let mut engine = HmacEngine::<sha512::HashEngine>::new(key);
    for part in parts {
        engine.input(part);
    }
    // The engine and `mac` are not wiped: their types give no way to (SE-051).
    let mac = engine.finalize();
    let mut out = Zeroizing::new([0; 64]);
    out.copy_from_slice(mac.as_ref());
    out
}

/// `BIP32Hash` (`core:src/hash.cpp:71-76`): HMAC-SHA512 under the chain code of a header byte, 32 bytes and the child
/// number in big-endian. Returned as its two halves' 64 bytes, wiped when dropped.
pub(crate) fn bip32_hash(
    chain_code: &[u8; 32],
    child: u32,
    header: u8,
    data: &[u8; 32],
) -> Zeroizing<[u8; 64]> {
    hmac_sha512(chain_code, &[&[header], data, &child.to_be_bytes()])
}

#[cfg(test)]
mod tests {
    use rbw_coreutil::hex_str;

    use super::*;

    #[test]
    fn known_answers() {
        // SHA-256("") and its second round; RIPEMD-160 of the first.
        assert_eq!(
            hex_str(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex_str(&hash256(b"")),
            "5df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456"
        );
        assert_eq!(
            hex_str(&hash160(b"")),
            "b472a266d0bd89c13706a4132ccfb16f7c3b9fcb"
        );
        assert_eq!(
            hex_str(&ripemd160(b"")),
            "9c1185a5c5e9fc54612808977ee8f548b2258d31"
        );
        assert_eq!(ripemd160(&sha256(b"abc")), hash160(b"abc"));
        // RFC 4231 test case 2.
        assert_eq!(
            hex_str(&*hmac_sha512(
                b"Jefe",
                &[b"what do ya want ", b"for nothing?"]
            )),
            "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"
        );
    }

    #[test]
    fn writer_is_the_hash_of_the_concatenation() {
        let mut writer = HashWriter::new();
        writer.put(b"ab");
        writer.put(b"");
        writer.put(b"c");
        assert_eq!(writer.clone().get_sha256(), sha256(b"abc"));
        assert_eq!(writer.get_hash(), hash256(b"abc"));
        let mut tagged = HashWriter::tagged("TapLeaf");
        tagged.put(b"x");
        let tag = sha256(b"TapLeaf");
        let mut all = Vec::new();
        all.extend_from_slice(&tag);
        all.extend_from_slice(&tag);
        all.push(b'x');
        assert_eq!(tagged.get_sha256(), sha256(&all));
    }
}
