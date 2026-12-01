//! The providers themselves: `FillableSigningProvider` and the MuSig2 secret nonces. Core has no unit test of them.

use rbw_descriptor::{
    DummySigningProvider, FillableSigningProvider, FlatSigningProvider, HidingSigningProvider,
    MuSig2SecNonces, ScriptId, SigningProvider,
};
use rbw_keys::musig::{MuSig2SecNonce, create_nonce};
use rbw_keys::opcode::OP_CHECKSIG;
use rbw_keys::script::MAX_SCRIPT_ELEMENT_SIZE;
use rbw_keys::{Key, PubKey, Script};

fn key(byte: u8, compressed: bool) -> Key {
    Key::from_slice(&[byte; 32], compressed).unwrap()
}

fn p2wpkh(key: &PubKey) -> Script {
    Script::new().op(0).data(&key.id().0)
}

/// `core:src/script/signingprovider.cpp:163-222`.
#[test]
fn keys_and_their_scripts() {
    let compressed = key(1, true);
    let uncompressed = key(2, false);
    let mut provider = FillableSigningProvider::new();
    provider.add_key(&compressed);
    provider.add_key_pub_key(&uncompressed, &uncompressed.pub_key());

    let id = compressed.pub_key().id();
    assert!(provider.get_key(&id).is_some_and(|key| key == compressed));
    assert!(provider.get_pub_key(&id) == Some(compressed.pub_key()));
    assert!(provider.get_key_origin(&id).is_none());
    let other = uncompressed.pub_key().id();
    assert!(provider.get_pub_key(&other) == Some(uncompressed.pub_key()));
    assert!(provider.key_ids() == [id, other].into());
    let unknown = key(3, true).pub_key().id();
    assert!(provider.get_key(&unknown).is_none() && provider.get_pub_key(&unknown).is_none());

    // "This adds the redeemscripts necessary to detect alternative outputs using the same keys": only for a key that can
    // be in a witness.
    let program = p2wpkh(&compressed.pub_key());
    assert!(provider.get_cscript(&ScriptId::of(&program)) == Some(program.clone()));
    assert!(provider.script_ids() == [ScriptId::of(&program)].into());

    let script = Script::new()
        .data(compressed.pub_key().as_bytes())
        .op(OP_CHECKSIG);
    assert!(provider.add_cscript(&script));
    assert!(provider.get_cscript(&ScriptId::of(&script)) == Some(script));
    assert_eq!(provider.script_ids().len(), 2);
    let largest = Script::from(vec![0; MAX_SCRIPT_ELEMENT_SIZE]);
    assert!(provider.add_cscript(&largest));
    let too_large = Script::from(vec![0; MAX_SCRIPT_ELEMENT_SIZE + 1]);
    assert!(!provider.add_cscript(&too_large));
    assert!(provider.get_cscript(&ScriptId::of(&too_large)).is_none());
    assert_eq!(provider.script_ids().len(), 3);
}

fn nonce(byte: u8) -> MuSig2SecNonce {
    let key = key(byte, true);
    let pub_key = key.pub_key();
    let aggregate = rbw_keys::musig::aggregate_pub_keys(&[pub_key]).unwrap();
    let random = |bytes: &mut [u8; 32]| {
        *bytes = [byte; 32];
        true
    };
    let (nonce, _) = create_nonce(&random, &[0; 32], &key, &aggregate, &[pub_key]).unwrap();
    nonce
}

/// A nonce is taken once, by whoever comes first, from all providers that share a map.
#[test]
fn a_nonce_is_taken_once() {
    let nonces = MuSig2SecNonces::new();
    let flat = FlatSigningProvider {
        musig2_sec_nonces: Some(nonces.clone()),
        ..FlatSigningProvider::default()
    };
    let hiding = HidingSigningProvider::new(&flat, true, true);
    let (one, two) = ([1; 32], [2; 32]);
    assert!(flat.take_musig2_sec_nonce(&one).is_none());
    flat.set_musig2_sec_nonce(&one, nonce(1));
    hiding.set_musig2_sec_nonce(&two, nonce(2));
    assert_eq!(nonces.len(), 2);
    assert!(!nonces.is_empty());
    // The one that is there stays.
    flat.set_musig2_sec_nonce(&one, nonce(3));
    assert_eq!(nonces.len(), 2);

    let copy = flat.clone();
    assert!(copy.take_musig2_sec_nonce(&two).is_some());
    assert!(flat.take_musig2_sec_nonce(&two).is_none());
    assert!(hiding.take_musig2_sec_nonce(&one).is_some());
    assert!(flat.take_musig2_sec_nonce(&one).is_none());
    assert!(nonces.is_empty());

    // Without a map a nonce is dropped, and so is one given to a provider that has none.
    let homeless = FlatSigningProvider::default();
    homeless.set_musig2_sec_nonce(&one, nonce(1));
    assert!(homeless.take_musig2_sec_nonce(&one).is_none());
    DummySigningProvider.set_musig2_sec_nonce(&one, nonce(1));
    assert!(DummySigningProvider.take_musig2_sec_nonce(&one).is_none());
}

/// `core:src/script/signingprovider.cpp:150-161`: the map of the first provider that has one.
#[test]
fn merging_keeps_the_map() {
    let nonces = MuSig2SecNonces::new();
    let with_map = FlatSigningProvider {
        musig2_sec_nonces: Some(nonces.clone()),
        ..FlatSigningProvider::default()
    };
    let mut merged = FlatSigningProvider::default();
    merged.merge(with_map.clone());
    merged.set_musig2_sec_nonce(&[1; 32], nonce(1));
    assert_eq!(nonces.len(), 1);
    let other = MuSig2SecNonces::new();
    let other_map = FlatSigningProvider {
        musig2_sec_nonces: Some(other.clone()),
        ..FlatSigningProvider::default()
    };
    merged
        .merge(other_map)
        .merge(FlatSigningProvider::default());
    merged.set_musig2_sec_nonce(&[2; 32], nonce(2));
    assert_eq!((nonces.len(), other.len()), (2, 0));
    assert_eq!(format!("{nonces:?}"), "MuSig2SecNonces(<redacted>)");
    let keystore = FillableSigningProvider::new();
    assert_eq!(
        format!("{keystore:?}"),
        "FillableSigningProvider(<redacted>)"
    );
}
