//! MuSig2 signing: nonces, partial signatures and the signature. Core has no unit test of `core:src/musig.cpp` but the one in
//! `bip328`; these are ours.

use std::collections::BTreeMap;

use rbw_keys::musig::{
    MuSig2Message, MuSig2SecNonce, PUB_NONCE_SIZE, Tweak, aggregate_pub_keys, create_aggregate_sig,
    create_nonce, create_partial_sig, session_id, synthetic_ext_pub_key,
};
use rbw_keys::{Key, PubKey, XOnlyPubKey};

use crate::rng::Rng;

const HASH: [u8; 32] = [0x5a; 32];

struct Signers {
    keys: Vec<Key>,
    participants: Vec<PubKey>,
    aggregate: PubKey,
}

impl Signers {
    fn new(seed: u64, count: usize) -> Self {
        let mut rng = Rng::new(seed);
        let keys: Vec<Key> = (0..count)
            .map(|_| Key::from_slice(&rng.array::<32>(), true).unwrap())
            .collect();
        let participants: Vec<PubKey> = keys.iter().map(Key::pub_key).collect();
        let aggregate = aggregate_pub_keys(&participants).unwrap();
        Self {
            keys,
            participants,
            aggregate,
        }
    }

    fn nonces(&self, seed: u64) -> (Vec<MuSig2SecNonce>, BTreeMap<PubKey, Vec<u8>>) {
        let mut secret = Vec::new();
        let mut public = BTreeMap::new();
        for (number, key) in (seed..).zip(&self.keys) {
            let random = |bytes: &mut [u8; 32]| {
                *bytes = Rng::new(number).array();
                true
            };
            let (sec_nonce, pub_nonce) =
                create_nonce(&random, &HASH, key, &self.aggregate, &self.participants).unwrap();
            assert_eq!(pub_nonce.len(), PUB_NONCE_SIZE);
            assert!(sec_nonce.is_valid());
            secret.push(sec_nonce);
            public.insert(key.pub_key(), pub_nonce);
        }
        (secret, public)
    }

    fn message<'a>(
        &'a self,
        tweaks: &'a [Tweak],
        pub_nonces: &'a BTreeMap<PubKey, Vec<u8>>,
    ) -> MuSig2Message<'a> {
        MuSig2Message {
            sighash: &HASH,
            aggregate: &self.aggregate,
            participants: &self.participants,
            tweaks,
            pub_nonces,
        }
    }
}

/// The key that a chain of tweaks makes of the aggregate, and the tweaks: steps of BIP32, and perhaps taproot's.
fn tweaked(aggregate: &PubKey, steps: &[u32], taproot: bool) -> (XOnlyPubKey, Vec<Tweak>) {
    let mut tweaks = Vec::new();
    let mut key = synthetic_ext_pub_key(aggregate);
    for step in steps {
        let (next, tweak) = key.derive_with_tweak(*step).unwrap();
        tweaks.push(Tweak {
            tweak,
            x_only: false,
        });
        key = next;
    }
    let x_only = XOnlyPubKey::from_pub_key(&key.pub_key).unwrap();
    if !taproot {
        return (x_only, tweaks);
    }
    tweaks.push(Tweak {
        tweak: x_only.tap_tweak_hash(None),
        x_only: true,
    });
    (x_only.create_tap_tweak(None).unwrap().0, tweaks)
}

#[test]
fn signatures_verify() {
    for count in 1..=4 {
        for (steps, taproot) in [
            (&[][..], false),
            (&[], true),
            (&[0], false),
            (&[1, 77], true),
        ] {
            let signers = Signers::new(u64::try_from(count).unwrap(), count);
            let (key, tweaks) = tweaked(&signers.aggregate, steps, taproot);
            let (mut secret, public) = signers.nonces(10);
            let message = signers.message(&tweaks, &public);
            let mut partials = BTreeMap::new();
            for (signer, sec_nonce) in signers.keys.iter().zip(&mut secret) {
                assert!(create_aggregate_sig(&message, &partials).is_none());
                let partial = create_partial_sig(&message, signer, sec_nonce).unwrap();
                partials.insert(signer.pub_key(), partial);
                // Once.
                assert!(!sec_nonce.is_valid());
                assert!(create_partial_sig(&message, signer, sec_nonce).is_none());
            }
            let signature = create_aggregate_sig(&message, &partials).unwrap();
            assert!(key.verify_schnorr(&HASH, &signature));

            // Not for another hash, other tweaks, or a wrong share.
            let other = MuSig2Message {
                sighash: &[1; 32],
                ..message
            };
            assert!(create_aggregate_sig(&other, &partials).is_none());
            let more = [
                &tweaks[..],
                &[Tweak {
                    tweak: [3; 32],
                    x_only: false,
                }],
            ]
            .concat();
            let other = signers.message(&more, &public);
            assert!(create_aggregate_sig(&other, &partials).is_none());
            partials.values_mut().next().unwrap()[31] ^= 1;
            assert!(create_aggregate_sig(&message, &partials).is_none());
        }
    }
}

/// What fails before there is a signature leaves the nonce as it was.
#[test]
fn a_failure_keeps_the_nonce() {
    let signers = Signers::new(50, 2);
    let (mut secret, public) = signers.nonces(60);
    let own = &signers.keys[0];
    let mut missing = public.clone();
    missing.remove(&signers.participants[1]);
    let mut short = public.clone();
    short.values_mut().for_each(|nonce| nonce.truncate(65));
    let mut not_points = public.clone();
    not_points.values_mut().for_each(|nonce| nonce.fill(0xff));
    let mut more = public.clone();
    more.insert(signers.aggregate, public.values().next().unwrap().clone());
    for nonces in [&missing, &short, &not_points, &more] {
        let message = signers.message(&[], nonces);
        assert!(create_partial_sig(&message, own, &mut secret[0]).is_none());
        assert!(secret[0].is_valid());
    }
    // A tweak that is no number, another aggregate, and participants that are not the aggregate's.
    let too_large = [Tweak {
        tweak: [0xff; 32],
        x_only: true,
    }];
    let message = signers.message(&too_large, &public);
    assert!(create_partial_sig(&message, own, &mut secret[0]).is_none());
    let message = signers.message(&[], &public);
    let other_aggregate = MuSig2Message {
        aggregate: &signers.participants[0],
        ..message
    };
    let reversed: Vec<PubKey> = signers.participants.iter().rev().copied().collect();
    let other_order = MuSig2Message {
        participants: &reversed,
        ..message
    };
    let nobody = MuSig2Message {
        participants: &[],
        ..message
    };
    for message in [other_aggregate, other_order, nobody] {
        assert!(create_partial_sig(&message, own, &mut secret[0]).is_none());
        assert!(create_aggregate_sig(&message, &BTreeMap::new()).is_none());
    }
    // The nonce of another key, and a key that takes no part. libsecp256k1 would stop the process at the first.
    assert!(create_partial_sig(&message, own, &mut secret[1]).is_none());
    let stranger = Key::from_slice(&[9; 32], true).unwrap();
    assert!(create_partial_sig(&message, &stranger, &mut secret[0]).is_none());
    assert!(secret.iter().all(MuSig2SecNonce::is_valid));
    assert!(create_partial_sig(&message, own, &mut secret[0]).is_some());
}

/// A nonce that nobody could make, and where it comes from.
#[test]
fn nonces() {
    let signers = Signers::new(70, 2);
    let key = &signers.keys[0];
    let make = |random: rbw_keys::musig::RandomSource<'_>, hash: &[u8; 32]| {
        create_nonce(random, hash, key, &signers.aggregate, &signers.participants)
            .map(|(_, public)| public)
    };
    assert!(make(&|_| false, &HASH).is_none());
    assert!(make(&|_| true, &HASH).is_none());
    let one = |bytes: &mut [u8; 32]| {
        *bytes = [1; 32];
        true
    };
    let two = |bytes: &mut [u8; 32]| {
        *bytes = [2; 32];
        true
    };
    let nonce = make(&one, &HASH).unwrap();
    assert!(nonce != make(&two, &HASH).unwrap());
    assert!(nonce != make(&one, &[7; 32]).unwrap());
    let aggregate = &signers.participants[1];
    assert!(create_nonce(&one, &HASH, key, aggregate, &signers.participants).is_none());
    assert!(create_nonce(&one, &HASH, key, &signers.aggregate, &[]).is_none());
}

/// `MuSig2SessionID` (`core:src/musig.cpp:125-130`): every part of it counts.
#[test]
fn session_ids() {
    let signers = Signers::new(80, 2);
    let [a, b] = signers.participants[..] else {
        panic!("two participants");
    };
    let nonce = vec![1; PUB_NONCE_SIZE];
    let mut other_nonce = nonce.clone();
    other_nonce[0] = 2;
    let ids = [
        session_id(&a, &b, &HASH, &nonce),
        session_id(&b, &a, &HASH, &nonce),
        session_id(&a, &a, &HASH, &nonce),
        session_id(&a, &b, &[0; 32], &nonce),
        session_id(&a, &b, &HASH, &other_nonce),
    ];
    for (index, id) in ids.iter().enumerate() {
        assert!(!ids[..index].contains(id));
    }
    assert!(ids[0] == session_id(&a, &b, &HASH, &nonce));
}

#[test]
fn nothing_is_shown() {
    let signers = Signers::new(90, 1);
    let (secret, public) = signers.nonces(91);
    let tweak = Tweak {
        tweak: [0xab; 32],
        x_only: false,
    };
    assert_eq!(format!("{:?}", secret[0]), "MuSig2SecNonce(<redacted>)");
    assert_eq!(format!("{tweak:?}"), "Tweak(<redacted>)");
    let message = signers.message(&[], &public);
    assert_eq!(format!("{message:?}"), "MuSig2Message(<redacted>)");
}
