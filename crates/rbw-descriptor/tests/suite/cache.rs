//! The descriptor cache: what an expansion puts into it, what can be made from it, and `MergeAndDiff`
//! (`core:src/script/descriptor.cpp:3033-3129`).

use rbw_descriptor::{CacheMismatch, DescriptorCache, FlatSigningProvider};
use rbw_keys::ExtPubKey;
use rbw_keys::bip32::HARDENED_FLAG;

use crate::material::{ext_key, parse_one, pub_hex, xprv, xpub};

/// The extended public key at the end of a path, derived with the private key.
fn at(n: u8, path: &[u32]) -> ExtPubKey {
    let mut key = ext_key(n);
    for &child in path {
        key = key.derive(child).unwrap();
    }
    key.neuter()
}

#[test]
fn what_is_cached() {
    let h = HARDENED_FLAG;
    let cached = |text: &str, position: u32| {
        let (descriptor, keys) = parse_one(text);
        let mut cache = DescriptorCache::new();
        descriptor
            .expand(
                position,
                &keys,
                &mut FlatSigningProvider::new(),
                Some(&mut cache),
            )
            .unwrap();
        cache
    };

    // A plain key: nothing.
    let cache = cached(&format!("pk({})", pub_hex(1)), 5);
    assert!(cache == DescriptorCache::new());

    // No hardened step: the parent, and the key itself when there is no wildcard.
    let cache = cached(&format!("pk({}/1/*)", xpub(1)), 5);
    assert_eq!(cache.parents().len(), 1);
    assert!(cache.parent(0) == Some(&at(1, &[1])));
    assert!(cache.all_derived().is_empty() && cache.all_last_hardened().is_empty());
    let cache = cached(&format!("pk({}/1/2)", xpub(1)), 5);
    assert!(cache.parent(0) == Some(&at(1, &[1, 2])));

    // A hardened step: also the key after the last one.
    let cache = cached(&format!("pk({}/1h/2'/3/4/*)", xprv(1)), 5);
    assert!(cache.parent(0) == Some(&at(1, &[h | 1, h | 2, 3, 4])));
    assert!(cache.last_hardened(0) == Some(&at(1, &[h | 1, h | 2])));
    assert!(cache.all_derived().is_empty());

    // A hardened wildcard: only the derived key.
    let cache = cached(&format!("pk({}/1h/2/*h)", xprv(1)), 5);
    assert!(cache.parents().is_empty() && cache.all_last_hardened().is_empty());
    assert!(cache.derived(0, 5) == Some(&at(1, &[h | 1, 2, h | 5])));
    assert!(cache.derived(0, 4).is_none() && cache.derived(1, 5).is_none());

    // The number of the expression counts from the left, and a musig() comes after its participants.
    let cache = cached(
        &format!(
            "tr(musig({},{}/7)/3/*,{{pk({}/1),pk({}/2)}})",
            xpub(1),
            xpub(2),
            xpub(3),
            xpub(4)
        ),
        9,
    );
    let numbers: Vec<u32> = cache.parents().keys().copied().collect();
    assert_eq!(numbers, [0, 1, 2, 3, 4]);
    assert!(cache.parent(1) == Some(&at(2, &[7])));
    assert!(cache.parent(3) == Some(&at(3, &[1])));
    assert!(cache.parent(4) == Some(&at(4, &[2])));
}

#[test]
fn without_the_key_or_the_cache_there_is_nothing() {
    let (hardened, keys) = parse_one(&format!("wpkh({}/0h/*)", xprv(1)));
    let none = FlatSigningProvider::new();
    let mut out = FlatSigningProvider::new();
    let mut cache = DescriptorCache::new();
    assert!(
        hardened
            .expand(0, &none, &mut out, Some(&mut cache))
            .is_none()
    );
    assert!(hardened.expand_from_cache(0, &cache, &mut out).is_none());
    assert!(cache == DescriptorCache::new());
    assert!(out.pub_keys.is_empty() && out.origins.is_empty() && out.scripts.is_empty());
    assert!(hardened.to_normalized_string(&none, None).is_none());

    // With the cache there is, at every position, and the normalized text too.
    let scripts = hardened
        .expand(0, &keys, &mut out, Some(&mut cache))
        .unwrap();
    let mut from_cache = FlatSigningProvider::new();
    assert!(hardened.expand_from_cache(0, &cache, &mut from_cache) == Some(scripts));
    assert!(from_cache.keys.is_empty());
    let seven = hardened.expand(7, &keys, &mut out, None);
    assert!(seven.is_some() && seven == hardened.expand_from_cache(7, &cache, &mut from_cache));
    assert!(
        hardened.to_normalized_string(&none, Some(&cache))
            == hardened.to_normalized_string(&keys, None)
    );

    // Not with a hardened wildcard: that needs each position.
    let (wildcard, keys) = parse_one(&format!("wpkh({}/*')", xprv(1)));
    let mut cache = DescriptorCache::new();
    wildcard
        .expand(0, &keys, &mut out, Some(&mut cache))
        .unwrap();
    assert!(wildcard.expand_from_cache(0, &cache, &mut out).is_some());
    assert!(wildcard.expand_from_cache(1, &cache, &mut out).is_none());
}

#[test]
fn a_failed_expansion_puts_nothing_out() {
    // The first key can be had, the second one not.
    let (descriptor, _) = parse_one(&format!("multi(1,{},{}/1h)", pub_hex(1), xpub(2)));
    let mut out = FlatSigningProvider::new();
    let provider = FlatSigningProvider::new();
    assert!(descriptor.expand(0, &provider, &mut out, None).is_none());
    assert!(out.pub_keys.is_empty() && out.origins.is_empty());
}

#[test]
fn a_position_is_below_two_to_the_31() {
    let (descriptor, keys) = parse_one(&format!("wpkh({}/*)", xprv(1)));
    let mut out = FlatSigningProvider::new();
    let cache = DescriptorCache::new();
    assert!(
        descriptor
            .expand(HARDENED_FLAG - 1, &keys, &mut out, None)
            .is_some()
    );
    let mut none = FlatSigningProvider::new();
    for position in [HARDENED_FLAG, u32::MAX] {
        assert!(
            descriptor
                .expand(position, &keys, &mut none, None)
                .is_none()
        );
        assert!(
            descriptor
                .expand_from_cache(position, &cache, &mut none)
                .is_none()
        );
        descriptor.expand_private(position, &keys, &mut none);
    }
    assert!(none.pub_keys.is_empty() && none.keys.is_empty());
}

#[test]
fn merge_and_diff() {
    let mut cache = DescriptorCache::new();
    cache.cache_parent(0, at(1, &[]));
    cache.cache_derived(1, 4, at(2, &[]));
    cache.cache_last_hardened(0, at(3, &[]));

    // What is there is not in the difference.
    let mut other = cache.clone();
    other.cache_parent(2, at(4, &[]));
    other.cache_derived(1, 5, at(5, &[]));
    other.cache_derived(3, 4, at(6, &[]));
    other.cache_last_hardened(2, at(7, &[]));
    let mut expected = DescriptorCache::new();
    expected.cache_parent(2, at(4, &[]));
    expected.cache_derived(1, 5, at(5, &[]));
    expected.cache_derived(3, 4, at(6, &[]));
    expected.cache_last_hardened(2, at(7, &[]));
    assert!(cache.merge_and_diff(&other) == Ok(expected));
    assert!(cache == other);
    assert!(cache.merge_and_diff(&other) == Ok(DescriptorCache::new()));

    // Another key for what is there is an error.
    type Change = fn(&mut DescriptorCache);
    let changes: [(Change, CacheMismatch, &str); 3] = [
        (
            |cache| cache.cache_parent(0, at(9, &[])),
            CacheMismatch::Parent,
            "MergeAndDiff: New cached parent xpub does not match already cached parent xpub",
        ),
        (
            |cache| cache.cache_derived(1, 4, at(9, &[])),
            CacheMismatch::Derived,
            "MergeAndDiff: New cached derived xpub does not match already cached derived xpub",
        ),
        (
            |cache| cache.cache_last_hardened(0, at(9, &[])),
            CacheMismatch::LastHardened,
            "MergeAndDiff: New cached last hardened xpub does not match already cached last hardened xpub",
        ),
    ];
    for (change, error, text) in changes {
        let mut other = DescriptorCache::new();
        change(&mut other);
        let before = cache.clone();
        assert!(cache.merge_and_diff(&other) == Err(error));
        assert_eq!(error.to_string(), text);
        assert!(cache == before);
    }
}
