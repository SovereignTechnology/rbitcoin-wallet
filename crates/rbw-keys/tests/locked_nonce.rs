//! A MuSig2 secret nonce in locked memory, tried in its own process: the kernel's count of locked pages (`VmLck` in
//! `/proc/self/status`) is the process's, so no other test may lock memory while it is read (`spec/06-security.md` §7).
//!
//! A kernel or a `RLIMIT_MEMLOCK` that refuses the lock is not a failure — the lock is best effort — but then nothing
//! may have been locked either, and the nonce must still sign. With `RBW_SANDBOX_REQUIRE=1`, which the gate sets, a
//! refused lock is a failure. Signing uses the nonce up: its page is unlocked then, not only when the nonce is dropped.

#![allow(clippy::print_stdout, clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::fs;

use rbw_keys::musig::{
    MuSig2Message, aggregate_pub_keys, create_aggregate_sig, create_nonce, create_partial_sig,
};
use rbw_keys::{Key, XOnlyPubKey};

const HASH: [u8; 32] = [0x5a; 32];

fn main() {
    let key = Key::from_slice(&[7; 32], true).unwrap();
    let participants = [key.pub_key()];
    let aggregate = aggregate_pub_keys(&participants).unwrap();
    let random = |bytes: &mut [u8; 32]| {
        *bytes = [1; 32];
        true
    };

    let initial = vmlck_kib();
    let (mut nonce, pub_nonce) =
        create_nonce(&random, &HASH, &key, &aggregate, &participants).unwrap();
    let locked = nonce.is_locked();
    let with_nonce = vmlck_kib();
    if std::env::var_os("RBW_SANDBOX_REQUIRE").is_some_and(|value| value == "1") {
        assert!(
            locked,
            "RBW_SANDBOX_REQUIRE=1 and the lock of the secret nonce was refused"
        );
    }
    if locked {
        assert!(
            with_nonce > initial,
            "the secret nonce is said to be locked but VmLck did not rise: {initial} -> {with_nonce} kB"
        );
    } else {
        assert_eq!(
            with_nonce, initial,
            "the lock of the secret nonce was refused but VmLck changed: {initial} -> {with_nonce} kB"
        );
    }

    let pub_nonces = BTreeMap::from([(key.pub_key(), pub_nonce)]);
    let message = MuSig2Message {
        sighash: &HASH,
        aggregate: &aggregate,
        participants: &participants,
        tweaks: &[],
        pub_nonces: &pub_nonces,
    };
    let partial = create_partial_sig(&message, &key, &mut nonce).unwrap();
    assert!(!nonce.is_valid());
    assert!(!nonce.is_locked());
    let signed = vmlck_kib();
    if locked {
        assert_eq!(
            signed, initial,
            "the secret nonce's page stayed locked after it signed: {initial} -> {with_nonce} -> {signed} kB"
        );
    }
    assert!(create_partial_sig(&message, &key, &mut nonce).is_none());

    // What came out of the locked buffer is the nonce that went in: the signature verifies.
    let partials = BTreeMap::from([(key.pub_key(), partial)]);
    let signature = create_aggregate_sig(&message, &partials).unwrap();
    let output_key = XOnlyPubKey::from_pub_key(&aggregate).unwrap();
    assert!(output_key.verify_schnorr(&HASH, &signature));

    println!(
        "locked secret nonce: lock {}; VmLck {initial} -> {with_nonce} -> {signed} kB",
        if locked {
            "applied"
        } else {
            "refused (best effort)"
        }
    );
}

fn vmlck_kib() -> u64 {
    let status = match fs::read_to_string("/proc/self/status") {
        Ok(status) => status,
        Err(why) => panic!("cannot read /proc/self/status: {why}"),
    };
    for line in status.lines() {
        if let Some(value) = line.strip_prefix("VmLck:") {
            let number = value.trim().trim_end_matches("kB").trim();
            return match number.parse() {
                Ok(kib) => kib,
                Err(why) => panic!("VmLck is not a number: {why}"),
            };
        }
    }
    panic!("/proc/self/status has no VmLck line");
}
