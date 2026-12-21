//! MuSig2 (BIP327) and the extended key of an aggregate key (BIP328): `core:src/musig.cpp`.
//!
//! Signing takes two rounds. Each participant makes a nonce ([`create_nonce`]) and gives away its public half. When all
//! public nonces are there, each makes a partial signature ([`create_partial_sig`]), which uses up the secret half. The
//! partial signatures make the signature ([`create_aggregate_sig`]).
//!
//! A secret nonce that signs twice gives away the private key. [`MuSig2SecNonce`] has no copy and signs once; it is
//! never written anywhere (`spec/03a` WK-607), and is held in memory locked where the kernel allows it, as a private key
//! is (`spec/06-security.md` §7).

use std::collections::BTreeMap;

use rbw_sandbox::LockedBytes;
use secp256k1::musig::{
    AggregatedNonce, KeyAggCache, PartialSignature, PublicNonce, SecretNonce, Session,
    SessionSecretRand, new_nonce_pair,
};
use secp256k1::{PublicKey, Scalar};
use zeroize::Zeroizing;

use crate::bip32::{ChainCode, ExtPubKey};
use crate::hash::HashWriter;
use crate::key::{Key, KeyPair};
use crate::pubkey::PubKey;
use crate::secret::redacted_debug;
use crate::serialize::{Sink, write_bytes};

/// `MUSIG_CHAINCODE` (`core:src/musig.cpp:14`): the chain code BIP328 gives every aggregate key.
const CHAIN_CODE: [u8; 32] = [
    0x86, 0x80, 0x87, 0xca, 0x02, 0xa6, 0xf9, 0x74, 0xc4, 0x59, 0x89, 0x24, 0xc3, 0x6b, 0x57, 0x76,
    0x2d, 0x32, 0xcb, 0x45, 0x71, 0x71, 0x67, 0xe3, 0x00, 0x62, 0x2c, 0x71, 0x67, 0xe3, 0x89, 0x65,
];

/// `MUSIG2_PUBNONCE_SIZE` (`core:src/musig.h:18`).
pub const PUB_NONCE_SIZE: usize = 66;

/// The size of a secret nonce inside libsecp256k1.
const SEC_NONCE_SIZE: usize = 132;

/// A source of strong random bytes: it fills the array, or says that it cannot. It must never give the same bytes twice.
pub type RandomSource<'a> = &'a dyn Fn(&mut [u8; 32]) -> bool;

/// A number that is added to an aggregate key, times the generator: for a BIP32 step or the commitment of taproot. Core
/// has a pair.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Tweak {
    /// The number.
    pub tweak: [u8; 32],
    /// Whether it is added to the point with the same X coordinate whose Y coordinate is even, as taproot does.
    pub x_only: bool,
}

/// A secret nonce: `MuSig2SecNonce` (`core:src/musig.h:40-58`). It signs once, and is overwritten then or when dropped.
///
/// Core keeps it in a `secure_unique_ptr` (`core:src/musig.cpp:89`, `:92`), memory that is locked; so is this one, in a
/// buffer of its own (`rbw-sandbox`'s `LockedBytes`) that is locked where the kernel allows it. The lock is best effort,
/// as for a private key: a refused lock leaves the nonce usable and swappable (`spec/06-security.md` §7).
pub struct MuSig2SecNonce {
    /// As libsecp256k1 has it. `None` once it has signed.
    nonce: Option<LockedBytes>,
    /// The key it was made for. libsecp256k1 stops the process when another one signs with it.
    pub_key: PublicKey,
}

redacted_debug! {
    Tweak => "Tweak",
    MuSig2SecNonce => "MuSig2SecNonce",
}

impl MuSig2SecNonce {
    /// `IsValid` (`core:src/musig.cpp:120-123`): whether it has not signed yet.
    pub fn is_valid(&self) -> bool {
        self.nonce.is_some()
    }

    /// Whether the kernel locked the nonce into memory. `false` once it has signed, and when the lock was refused.
    pub fn is_locked(&self) -> bool {
        self.nonce.as_ref().is_some_and(LockedBytes::is_locked)
    }

    /// The nonce, for the one signature it makes. It is taken out before it is read, so that it never signs again,
    /// whatever follows; its buffer is overwritten, unlocked and unmapped when this returns. libsecp256k1 takes the
    /// nonce by value, so a copy of it is on the stack while it signs (`spec/06-security.md` SE-051), and signing
    /// overwrites the copy it is given.
    fn take(&mut self) -> Option<SecretNonce> {
        let buffer = self.nonce.take()?;
        let bytes = Zeroizing::new(*buffer.expose().first_chunk::<SEC_NONCE_SIZE>()?);
        Some(SecretNonce::dangerous_from_bytes(*bytes))
    }
}

/// `GetMuSig2KeyAggCache` (`core:src/musig.cpp:16-40`).
fn key_agg_cache(keys: &[PubKey]) -> Option<KeyAggCache> {
    let points: Vec<PublicKey> = keys.iter().map(PubKey::parse).collect::<Option<_>>()?;
    // `KeyAggCache::new` panics without a key.
    if points.is_empty() {
        return None;
    }
    Some(KeyAggCache::new(&points.iter().collect::<Vec<_>>()))
}

/// `GetCPubKeyFromMuSig2KeyAggCache` (`core:src/musig.cpp:42-55`).
fn plain_key(cache: &KeyAggCache) -> PubKey {
    PubKey::from_point(&cache.agg_pk_full(), /* compressed */ true)
}

/// `MuSig2AggregatePubkeys` with the aggregate that is expected (`core:src/musig.cpp:57-66`).
fn cache_of(keys: &[PubKey], aggregate: &PubKey) -> Option<KeyAggCache> {
    key_agg_cache(keys).filter(|cache| plain_key(cache) == *aggregate)
}

/// `MuSig2AggregatePubkeys` (`core:src/musig.cpp:68-72`): the aggregate of the keys in the order given, compressed. The
/// order matters; a descriptor sorts its keys first. `None` without a key, and when libsecp256k1 cannot read one.
pub fn aggregate_pub_keys(keys: &[PubKey]) -> Option<PubKey> {
    key_agg_cache(keys).map(|cache| plain_key(&cache))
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

/// `MuSig2SessionID` (`core:src/musig.cpp:125-130`): what a secret nonce is kept under.
pub fn session_id(
    script_pub_key: &PubKey,
    participant: &PubKey,
    sighash: &[u8; 32],
    pub_nonce: &[u8],
) -> [u8; 32] {
    let mut hasher = HashWriter::new();
    script_pub_key.serialize(&mut hasher);
    participant.serialize(&mut hasher);
    hasher.put(sighash);
    write_bytes(&mut hasher, pub_nonce);
    hasher.get_sha256()
}

/// `CreateMuSig2Nonce` (`core:src/musig.cpp:132-163`): a nonce for one signature, and its public half. Core draws the
/// random bytes itself; here `random` does. `None` where Core's answer is empty, and when there are no random bytes.
pub fn create_nonce(
    random: RandomSource<'_>,
    sighash: &[u8; 32],
    key: &Key,
    aggregate: &PubKey,
    participants: &[PubKey],
) -> Option<(MuSig2SecNonce, Vec<u8>)> {
    let cache = cache_of(participants, aggregate)?;
    let pub_key = key.pub_key().parse()?;
    let secret = key.curve()?;
    let mut seed = Zeroizing::new([0; 32]);
    // `SessionSecretRand` panics on zeros.
    if !random(&mut seed) || *seed == [0; 32] {
        return None;
    }
    let (secret_nonce, public_nonce) = new_nonce_pair(
        SessionSecretRand::assume_uniformly_random(*seed),
        Some(&cache),
        Some(secret.0),
        pub_key,
        Some(sighash),
        None,
    );
    let bytes = Zeroizing::new(secret_nonce.dangerous_into_bytes());
    let nonce = MuSig2SecNonce {
        nonce: Some(LockedBytes::from_slice(&*bytes)),
        pub_key,
    };
    Some((nonce, public_nonce.serialize().to_vec()))
}

/// A public nonce of one of the participants.
fn pub_nonce_of(nonces: &BTreeMap<PubKey, Vec<u8>>, participant: &PubKey) -> Option<PublicNonce> {
    let bytes: &[u8; PUB_NONCE_SIZE] = nonces.get(participant)?.as_slice().try_into().ok()?;
    PublicNonce::from_byte_array(bytes).ok()
}

/// The steps that both [`create_partial_sig`] and [`create_aggregate_sig`] have: the nonces are added up, the tweaks
/// applied, and the session made (`core:src/musig.cpp:209-230`, `:300-321`).
fn session(
    cache: &mut KeyAggCache,
    nonces: &[&PublicNonce],
    tweaks: &[Tweak],
    sighash: &[u8; 32],
) -> Option<Session> {
    // `AggregatedNonce::new` panics without a nonce.
    if nonces.is_empty() {
        return None;
    }
    let nonce = AggregatedNonce::new(nonces);
    for tweak in tweaks {
        let number = Scalar::from_be_bytes(tweak.tweak).ok()?;
        if tweak.x_only {
            cache.pubkey_xonly_tweak_add(&number).ok()?;
        } else {
            cache.pubkey_ec_tweak_add(&number).ok()?;
        }
    }
    Some(Session::new(cache, nonce, sighash))
}

/// What [`create_partial_sig`] and [`create_aggregate_sig`] sign.
#[derive(Clone, Copy)]
pub struct MuSig2Message<'a> {
    /// The hash.
    pub sighash: &'a [u8; 32],
    /// The aggregate of the participants.
    pub aggregate: &'a PubKey,
    /// The participants, in their order.
    pub participants: &'a [PubKey],
    /// What is added to the aggregate.
    pub tweaks: &'a [Tweak],
    /// The public nonces of the participants.
    pub pub_nonces: &'a BTreeMap<PubKey, Vec<u8>>,
}

redacted_debug!(MuSig2Message<'_> => "MuSig2Message");

/// `CreateMuSig2PartialSig` (`core:src/musig.cpp:165-252`): the partial signature of one participant, verified. It uses
/// the nonce up; when it fails before it signs, the nonce stays valid.
pub fn create_partial_sig(
    message: &MuSig2Message<'_>,
    key: &Key,
    sec_nonce: &mut MuSig2SecNonce,
) -> Option<[u8; 32]> {
    let pair = KeyPair::new(key, None)?;
    let mut cache = cache_of(message.participants, message.aggregate)?;
    if message.pub_nonces.len() != message.participants.len() {
        return None;
    }
    let own = key.pub_key();
    let mut own_signer = None;
    let mut nonces = Vec::with_capacity(message.participants.len());
    for participant in message.participants {
        let nonce = pub_nonce_of(message.pub_nonces, participant)?;
        if *participant == own {
            own_signer = Some((nonce, participant.parse()?));
        }
        nonces.push(nonce);
    }
    let (own_nonce, own_point) = own_signer?;
    let session = session(
        &mut cache,
        &nonces.iter().collect::<Vec<_>>(),
        message.tweaks,
        message.sighash,
    )?;
    if sec_nonce.pub_key != own_point {
        return None;
    }
    let signature = session.partial_sign(sec_nonce.take()?, pair.curve_pair(), &cache);
    session
        .partial_verify(&cache, &signature, &own_nonce, own_point)
        .then(|| signature.serialize())
}

/// `CreateMuSig2AggregateSig` (`core:src/musig.cpp:254-338`): the signature of all participants, when each partial
/// signature verifies.
pub fn create_aggregate_sig(
    message: &MuSig2Message<'_>,
    partial_sigs: &BTreeMap<PubKey, [u8; 32]>,
) -> Option<[u8; 64]> {
    let mut cache = cache_of(message.participants, message.aggregate)?;
    let count = message.participants.len();
    if message.pub_nonces.len() != count || partial_sigs.len() != count {
        return None;
    }
    let mut signers = Vec::with_capacity(count);
    for participant in message.participants {
        let nonce = pub_nonce_of(message.pub_nonces, participant)?;
        let signature = PartialSignature::from_byte_array(partial_sigs.get(participant)?).ok()?;
        signers.push((participant.parse()?, nonce, signature));
    }
    let session = session(
        &mut cache,
        &signers
            .iter()
            .map(|(_, nonce, _)| nonce)
            .collect::<Vec<_>>(),
        message.tweaks,
        message.sighash,
    )?;
    for (key, nonce, signature) in &signers {
        if !session.partial_verify(&cache, signature, nonce, *key) {
            return None;
        }
    }
    // `partial_sig_agg` panics without a signature; there is one for each key.
    let signatures: Vec<&PartialSignature> =
        signers.iter().map(|(_, _, signature)| signature).collect();
    let signature = session.partial_sig_agg(&signatures);
    Some(signature.assume_valid().to_byte_array())
}
