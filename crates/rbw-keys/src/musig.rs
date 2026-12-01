//! MuSig2 key aggregation (BIP327) and the extended key of an aggregate key (BIP328): `core:src/musig.cpp:12-83`.
//!
//! Only public keys. The nonces and partial signatures of the rest of that file are not built.

use secp256k1::PublicKey;
use secp256k1::musig::KeyAggCache;

use crate::bip32::{ChainCode, ExtPubKey};
use crate::pubkey::PubKey;

/// `MUSIG_CHAINCODE` (`core:src/musig.cpp:14`): the chain code BIP328 gives every aggregate key.
const CHAIN_CODE: [u8; 32] = [
    0x86, 0x80, 0x87, 0xca, 0x02, 0xa6, 0xf9, 0x74, 0xc4, 0x59, 0x89, 0x24, 0xc3, 0x6b, 0x57, 0x76,
    0x2d, 0x32, 0xcb, 0x45, 0x71, 0x71, 0x67, 0xe3, 0x00, 0x62, 0x2c, 0x71, 0x67, 0xe3, 0x89, 0x65,
];

/// `MuSig2AggregatePubkeys` (`core:src/musig.cpp:68-72`): the aggregate of the keys in the order given, compressed. The
/// order matters; a descriptor sorts its keys first. `None` without a key, and when libsecp256k1 cannot read one.
pub fn aggregate_pub_keys(keys: &[PubKey]) -> Option<PubKey> {
    let points: Vec<PublicKey> = keys.iter().map(PubKey::parse).collect::<Option<_>>()?;
    // `KeyAggCache::new` panics without a key.
    if points.is_empty() {
        return None;
    }
    let cache = KeyAggCache::new(&points.iter().collect::<Vec<_>>());
    Some(PubKey::from_point(
        &cache.agg_pk_full(),
        /* compressed */ true,
    ))
}

/// `CreateMuSig2SyntheticXpub` (`core:src/musig.cpp:74-83`): the extended key an aggregate key is derived from.
pub fn synthetic_ext_pub_key(aggregate: &PubKey) -> ExtPubKey {
    ExtPubKey {
        version: [0; 4],
        depth: 0,
        fingerprint: [0; 4],
        child: 0,
        chain_code: ChainCode(CHAIN_CODE),
        pub_key: *aggregate,
    }
}
