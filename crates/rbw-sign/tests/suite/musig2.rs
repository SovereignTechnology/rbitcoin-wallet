//! MuSig2 from the first nonce to a transaction that verifies, with PSBTs that go from party to party. The descriptors are
//! those of `core:test/functional/wallet_musig.py:344-359` that need no miniscript.

use std::sync::Arc;

use rbw_descriptor::{FlatSigningProvider, MuSig2SecNonces, parse};
use rbw_keys::key_io::{encode_ext_key, encode_ext_pub_key};
use rbw_keys::params::REGTEST;
use rbw_keys::sighash::{SIGHASH_ALL, SIGHASH_ANYONECANPAY};
use rbw_keys::{ExtKey, Script, Transaction};
use rbw_psbt::{
    PartiallySignedTransaction, PsbtError, PsbtVersion, combine_psbts, precompute_psbt_data,
};
use rbw_sign::{Coins, PsbtFillOptions, finalize_and_extract_psbt, finalize_psbt, sign_psbt_input};

use crate::common::{Counter, coins, expand, funding, spending, verify};

/// `H_POINT` of Core's test.
const H: &str = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";

/// Who has one of the keys.
struct Party {
    script: Script,
    provider: FlatSigningProvider,
    nonces: MuSig2SecNonces,
    random: Counter,
}

impl Party {
    /// The party with key `own` of `count`. The text has `$0`, `$1` and so on where the keys are.
    fn new(text: &str, own: usize, count: usize, random: u64) -> Self {
        let mut text = text.replace("$H", H);
        for number in (0..count).rev() {
            let key = ExtKey::from_seed(&[u8::try_from(number + 1).unwrap(); 32]).unwrap();
            let shown = if number == own {
                encode_ext_key(&key, &REGTEST)
            } else {
                encode_ext_pub_key(&key.neuter(), &REGTEST).unwrap()
            };
            text = text.replace(&format!("${number}"), shown.expose());
        }
        let mut keys = FlatSigningProvider::new();
        let descriptors = parse(&text, &REGTEST, &mut keys, false).unwrap();
        let (script, mut provider) = expand(&descriptors[0], &keys, 3);
        let nonces = MuSig2SecNonces::new();
        provider.musig2_sec_nonces = Some(nonces.clone());
        Self {
            script,
            provider,
            nonces,
            random: Counter::starting_at(random),
        }
    }

    fn sign(
        &self,
        psbt: &mut PartiallySignedTransaction,
        sighash_type: Option<i32>,
    ) -> Result<(), PsbtError> {
        let random = |bytes: &mut [u8; 32]| self.random.fill(bytes);
        let options = PsbtFillOptions {
            sighash_type,
            finalize: false,
            random: Some(&random),
            ..PsbtFillOptions::default()
        };
        let data = precompute_psbt_data(psbt).unwrap();
        sign_psbt_input(&self.provider, psbt, 0, Some(&data), &options, None)
    }
}

struct Session {
    parties: Vec<Party>,
    coins: Coins,
    psbt: PartiallySignedTransaction,
}

impl Session {
    fn new(text: &str, count: usize) -> Self {
        let parties: Vec<Party> = (0..count)
            .map(|own| Party::new(text, own, count, 1000 * u64::try_from(own + 1).unwrap()))
            .collect();
        let script = &parties[0].script;
        assert!(parties.iter().all(|party| party.script == *script));
        let funding = funding(std::slice::from_ref(script), 100_000);
        let transaction = spending(&funding, &[0]);
        let mut psbt = PartiallySignedTransaction::new(&transaction, PsbtVersion::V2);
        psbt.inputs[0].witness_utxo = funding.outputs[0].clone();
        Self {
            parties,
            coins: coins(&funding),
            psbt,
        }
    }

    /// Each of these signs a copy of the PSBT, and the copies are combined.
    fn round(
        &mut self,
        signers: &[usize],
        sighash_type: Option<i32>,
    ) -> Vec<Result<(), PsbtError>> {
        let mut results = Vec::new();
        let mut copies = Vec::new();
        for signer in signers {
            let mut copy = self.psbt.clone();
            results.push(self.parties[*signer].sign(&mut copy, sighash_type));
            copies.push(copy);
        }
        self.psbt = combine_psbts(&copies).unwrap();
        results
    }

    /// How many public nonces and partial signatures there are for each key and leaf.
    fn shares(&self) -> (Vec<usize>, Vec<usize>) {
        let input = &self.psbt.inputs[0];
        let nonces = input.musig2_pub_nonces.values();
        let partials = input.musig2_partial_sigs.values();
        (
            nonces.map(|shares| shares.len()).collect(),
            partials.map(|shares| shares.len()).collect(),
        )
    }

    fn finish(mut self) -> Transaction {
        let transaction = finalize_and_extract_psbt(&mut self.psbt).expect("a final transaction");
        assert_eq!(verify(&transaction, &self.coins), [Ok(())]);
        // As in Core, finalizing leaves these where they are.
        assert!(!self.psbt.inputs[0].musig2_partial_sigs.is_empty());
        transaction
    }
}

/// The two rounds. The numbers are how many nonces and partial signatures there are in the end, for each key and leaf.
fn success(text: &str, count: usize, sighash_type: Option<i32>, expected: &[usize]) -> Transaction {
    let mut session = Session::new(text, count);
    let all: Vec<usize> = (0..count).collect();
    let incomplete = vec![Err(PsbtError::Incomplete); count];
    assert_eq!(session.round(&all, sighash_type), incomplete, "{text}");
    assert_eq!(session.shares(), (expected.to_vec(), vec![]), "{text}");
    for party in &session.parties {
        assert_eq!(
            u64::try_from(party.nonces.len()).unwrap(),
            party.random.calls()
        );
        assert!(!party.nonces.is_empty());
    }
    assert_eq!(session.round(&all, sighash_type), incomplete, "{text}");
    assert_eq!(
        session.shares(),
        (expected.to_vec(), expected.to_vec()),
        "{text}"
    );
    // Every secret nonce has been used, and none was made in the second round.
    let made: u64 = session
        .parties
        .iter()
        .map(|party| party.random.calls())
        .sum();
    assert_eq!(made, u64::try_from(expected.iter().sum::<usize>()).unwrap());
    assert!(session.parties.iter().all(|party| party.nonces.is_empty()));
    session.finish()
}

/// The elements of the witness of a key path spend are one, of a script path spend three.
fn elements(transaction: &Transaction) -> usize {
    transaction.inputs[0].witness.len()
}

#[test]
fn key_path() {
    for text in [
        "rawtr(musig($0/<0;1>/*,$1/<1;2>/*,$2/<2;3>/*))",
        "tr(musig($0/0/*,$1/1/*,$2/2/*))",
        "tr(musig($0/<0;1;2>/*,$1/<1;2;3>/*,$2/<2;3;4>/*))",
        "rawtr(musig($0,$1,$2)/<0;1>/*)",
        "tr(musig($0,$1,$2)/<0;1>/*)",
    ] {
        let transaction = success(text, 3, None, &[3]);
        assert_eq!(transaction.inputs[0].witness[0].len(), 64);
    }
}

#[test]
fn another_hash_type() {
    let hash_type = SIGHASH_ALL | SIGHASH_ANYONECANPAY;
    let transaction = success(
        "rawtr(musig($0/<0;1>/*,$1/<1;2>/*,$2/<2;3>/*))",
        3,
        Some(i32::from(hash_type)),
        &[3],
    );
    let signature = &transaction.inputs[0].witness[0];
    assert_eq!(signature.len(), 65);
    assert_eq!(signature.last(), Some(&hash_type));
}

#[test]
fn script_path() {
    for (text, count, expected) in [
        (
            "tr($H,pk(musig($0/<0;1>/*,$1/<1;2>/*,$2/<2;3>/*)))",
            3,
            &[3][..],
        ),
        ("tr($H,pk(musig($0,$1,$2)/<0;1>/*))", 3, &[3]),
        (
            "tr($H,{pk(musig($0,$1,$2)/<0;1>/*),pk(musig($3,$4,$5)/0/*)})",
            6,
            &[3, 3],
        ),
    ] {
        let transaction = success(text, count, None, expected);
        assert_eq!(elements(&transaction), 3);
    }
    // Which of the two keys comes first is not known.
    let text = "tr($H,{pk(musig($0,$1,$2)/<0;1>/*),pk(musig($1,$2)/0/*)})";
    let mut session = Session::new(text, 3);
    session.round(&[0, 1, 2], None);
    session.round(&[0, 1, 2], None);
    let (mut nonces, partials) = session.shares();
    nonces.sort_unstable();
    assert_eq!(nonces, [2, 3]);
    assert_eq!(partials.iter().sum::<usize>(), 5);
    assert_eq!(elements(&session.finish()), 3);
}

/// The key path is taken when all sign, and a leaf when the first party does not.
#[test]
fn key_path_or_script_path() {
    let text = "tr(musig($0,$1,$2)/<3;4>/*,{pk(musig($0,$1)/<5;6>/*),pk(musig($1,$2)/7/*)})";
    for (signers, expected) in [(&[0, 1, 2][..], 1), (&[1, 2], 3)] {
        let mut session = Session::new(text, 3);
        session.round(signers, None);
        session.round(signers, None);
        assert_eq!(elements(&session.finish()), expected);
    }
}

/// `test_failure_case_1` to `_3` of Core's test: a nonce, a partial signature or all partial signatures are missing.
#[test]
fn something_is_missing() {
    let text = "tr(musig($0/<0;1>/*,$1/<1;2>/*,$2/<2;3>/*))";
    let mut session = Session::new(text, 3);
    session.round(&[0, 1], None);
    assert_eq!(session.shares(), (vec![2], vec![]));
    // The parties that have given their nonces do not make others, and sign nothing.
    session.round(&[0, 1], None);
    assert_eq!(session.shares(), (vec![2], vec![]));
    assert!(
        session.parties[..2]
            .iter()
            .all(|party| party.random.calls() == 1)
    );
    assert!(!finalize_psbt(&mut session.psbt.clone()));

    session.round(&[2], None);
    assert_eq!(session.shares(), (vec![3], vec![]));
    assert!(!finalize_psbt(&mut session.psbt.clone()));
    session.round(&[1, 2], None);
    assert_eq!(session.shares(), (vec![3], vec![2]));
    assert!(!finalize_psbt(&mut session.psbt.clone()));
    session.round(&[0], None);
    session.finish();
}

/// The last party of the second round can go on to the signature itself.
#[test]
fn the_next_one_to_sign_aggregates() {
    let mut session = Session::new("tr(musig($0,$1,$2)/<0;1>/*)", 3);
    session.round(&[0, 1, 2], None);
    session.round(&[0, 1, 2], None);
    assert!(session.psbt.inputs[0].tap_key_sig.is_empty());
    assert_eq!(session.round(&[1], None), [Ok(())]);
    assert_eq!(session.psbt.inputs[0].tap_key_sig.len(), 64);
    session.finish();
}

/// A nonce signs once: after a party has signed, no other PSBT gets a signature with its nonce.
#[test]
fn a_nonce_signs_once() {
    let mut session = Session::new("rawtr(musig($0,$1,$2)/<0;1>/*)", 3);
    session.round(&[0, 1], None);
    let mut one = session.psbt.clone();
    let mut other = session.psbt.clone();
    assert!(session.parties[2].sign(&mut one, None).is_err());
    // The same party with other random bytes, as if it had started again.
    let again = Party::new("rawtr(musig($0,$1,$2)/<0;1>/*)", 2, 3, 77_777);
    assert!(again.sign(&mut other, None).is_err());
    let nonces = |psbt: &PartiallySignedTransaction| psbt.inputs[0].musig2_pub_nonces.clone();
    assert!(nonces(&one) != nonces(&other));

    let signer = &session.parties[0];
    let partials = |psbt: &PartiallySignedTransaction| {
        let shares = psbt.inputs[0].musig2_partial_sigs.values();
        shares.map(|shares| shares.len()).sum::<usize>()
    };
    assert_eq!(signer.nonces.len(), 1);
    signer.sign(&mut one, None).unwrap_err();
    assert_eq!(partials(&one), 1);
    assert!(signer.nonces.is_empty());
    signer.sign(&mut other, None).unwrap_err();
    assert_eq!(partials(&other), 0);
    let mut unsigned = one.clone();
    unsigned.inputs[0].musig2_partial_sigs.clear();
    signer.sign(&mut unsigned, None).unwrap_err();
    assert_eq!(partials(&unsigned), 0);
}

/// A nonce is for the hash it was made for: not for another transaction.
#[test]
fn another_transaction() {
    let mut session = Session::new("rawtr(musig($0,$1)/<0;1>/*)", 2);
    session.round(&[0, 1], None);
    let mut other = session.psbt.clone();
    other.outputs[0].amount = 2;
    session.parties[0].sign(&mut other, None).unwrap_err();
    assert!(other.inputs[0].musig2_partial_sigs.is_empty());
    assert_eq!(session.parties[0].nonces.len(), 1);
    session.round(&[0, 1], None);
    session.finish();
}

/// A partial signature or a nonce that is not right makes no signature.
#[test]
fn something_is_wrong() {
    let mut session = Session::new("rawtr(musig($0,$1)/<0;1>/*)", 2);
    session.round(&[0, 1], None);
    let party = &session.parties[0];
    let mut bad_nonce = session.psbt.clone();
    for nonces in bad_nonce.inputs[0].musig2_pub_nonces.values_mut() {
        for (participant, nonce) in nonces {
            if !party.provider.keys.contains_key(&participant.id()) {
                nonce.truncate(65);
            }
        }
    }
    assert!(party.sign(&mut bad_nonce, None).is_err());
    assert!(bad_nonce.inputs[0].musig2_partial_sigs.is_empty());
    // The party's own nonce has not signed, and is kept.
    assert_eq!(party.nonces.len(), 1);

    session.round(&[0, 1], None);
    let mut bad_partial = session.psbt.clone();
    for partials in bad_partial.inputs[0].musig2_partial_sigs.values_mut() {
        partials.values_mut().next().unwrap()[31] ^= 1;
    }
    assert!(!finalize_psbt(&mut bad_partial));
    assert!(bad_partial.inputs[0].tap_key_sig.is_empty());
    // Those of two parties in each other's place.
    let mut swapped = session.psbt.clone();
    for partials in swapped.inputs[0].musig2_partial_sigs.values_mut() {
        let values: Vec<[u8; 32]> = partials.values().rev().copied().collect();
        for (partial, value) in partials.values_mut().zip(values) {
            *partial = value;
        }
    }
    assert!(!finalize_psbt(&mut swapped));
    session.finish();
}

/// Without random bytes, with a source that fails, and with one that gives zeros there is no nonce; without a place to keep
/// it, there is one and no signature.
#[test]
fn no_nonce() {
    let session = Session::new("rawtr(musig($0,$1)/<0;1>/*)", 2);
    let party = &session.parties[0];
    let data = precompute_psbt_data(&session.psbt).unwrap();
    let try_with = |random: Option<rbw_keys::musig::RandomSource<'_>>| {
        let mut psbt = session.psbt.clone();
        let options = PsbtFillOptions {
            random,
            ..PsbtFillOptions::default()
        };
        sign_psbt_input(&party.provider, &mut psbt, 0, Some(&data), &options, None).unwrap_err();
        psbt.inputs[0]
            .musig2_pub_nonces
            .values()
            .map(|nonces| nonces.len())
            .sum::<usize>()
    };
    assert_eq!(try_with(None), 0);
    assert_eq!(try_with(Some(&|_| false)), 0);
    assert_eq!(
        try_with(Some(&|bytes| {
            *bytes = [0; 32];
            true
        })),
        0
    );
    assert!(party.nonces.is_empty());
    assert_eq!(try_with(Some(&|bytes| party.random.fill(bytes))), 1);
    assert_eq!(party.nonces.len(), 1);

    let mut homeless = session.parties[1].provider.clone();
    homeless.musig2_sec_nonces = None;
    let mut psbt = session.psbt.clone();
    let random = |bytes: &mut [u8; 32]| party.random.fill(bytes);
    let options = PsbtFillOptions {
        random: Some(&random),
        ..PsbtFillOptions::default()
    };
    for provider in [&homeless, &party.provider, &homeless] {
        let _ = sign_psbt_input(provider, &mut psbt, 0, Some(&data), &options, None);
    }
    let input = &psbt.inputs[0];
    assert_eq!(input.musig2_pub_nonces.values().next().unwrap().len(), 2);
    assert!(input.musig2_partial_sigs.is_empty());
}

/// A participant that is there twice never signs: there is one nonce for two places.
#[test]
fn the_same_key_twice() {
    let text = "rawtr(musig($0/0/*,$0/0/*))";
    let party = Party::new(text, 0, 1, 5);
    let funding = funding(std::slice::from_ref(&party.script), 1000);
    let transaction = spending(&funding, &[0]);
    let mut psbt = PartiallySignedTransaction::new(&transaction, PsbtVersion::V2);
    psbt.inputs[0].non_witness_utxo = Some(Arc::new(funding));
    for _ in 0..3 {
        party.sign(&mut psbt, None).unwrap_err();
    }
    assert!(psbt.inputs[0].musig2_partial_sigs.is_empty());
    assert!(!finalize_psbt(&mut psbt));
}

/// Two parties of two inputs at once, with a store of nonces that holds for both.
#[test]
fn two_inputs() {
    let text = "tr(musig($0,$1)/0/*)";
    let parties: Vec<Party> = (0..2)
        .map(|own| Party::new(text, own, 2, 100 * u64::try_from(own + 1).unwrap()))
        .collect();
    let script = parties[0].script.clone();
    let funding = funding(&[script.clone(), script], 1000);
    let transaction = spending(&funding, &[0, 1]);
    let mut psbt = PartiallySignedTransaction::new(&transaction, PsbtVersion::V2);
    for (input, output) in psbt.inputs.iter_mut().zip(&funding.outputs) {
        input.witness_utxo = output.clone();
    }
    for _ in 0..2 {
        for party in &parties {
            let random = |bytes: &mut [u8; 32]| party.random.fill(bytes);
            let options = PsbtFillOptions {
                random: Some(&random),
                ..PsbtFillOptions::default()
            };
            let data = precompute_psbt_data(&psbt).unwrap();
            for index in 0..2 {
                let _ = sign_psbt_input(
                    &party.provider,
                    &mut psbt,
                    index,
                    Some(&data),
                    &options,
                    None,
                );
            }
            assert!(party.nonces.len() == 2 || party.nonces.is_empty());
        }
    }
    let transaction = finalize_and_extract_psbt(&mut psbt).unwrap();
    assert_eq!(verify(&transaction, &coins(&funding)), [Ok(()), Ok(())]);
    let [first, second] = &transaction.inputs[..] else {
        panic!("two inputs");
    };
    assert!(first.witness != second.witness);
}
