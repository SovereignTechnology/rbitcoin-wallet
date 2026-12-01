//! Properties over generated values. The generator is deterministic, so a failure can be repeated.

use rbw_keys::bip32::{ChainCode, HARDENED_FLAG};
use rbw_keys::destination::WitnessUnknown;
use rbw_keys::ecdsa_der::{
    is_defined_hashtype_signature, is_low_der_signature, is_valid_signature_encoding,
};
use rbw_keys::key_io::{
    decode_destination, decode_ext_key, decode_ext_pub_key, decode_secret, encode_destination,
    encode_ext_key, encode_ext_pub_key, encode_secret,
};
use rbw_keys::params::{MAIN, REGTEST, SIGNET, TESTNET, TESTNET4};
use rbw_keys::script::{script_num_from_bytes, script_num_to_bytes};
use rbw_keys::serialize::Reader;
use rbw_keys::sighash::{
    PrecomputedTransactionData, find_and_delete, legacy_signature_hash, schnorr_signature_hash,
    witness_v0_signature_hash,
};
use rbw_keys::solver::{match_multi_a, solve};
use rbw_keys::transaction::{decode_hex_tx, decode_tx};
use rbw_keys::{
    AddressParams, Destination, ExtKey, ExtPubKey, Key, OutPoint, PubKey, Script, Transaction,
    TxIn, TxOut, Txid, XOnlyPubKey, bech32, extract_destination, is_valid_destination,
    script_for_destination,
};

use crate::rng::Rng;

const CHAINS: [&AddressParams; 5] = [&MAIN, &TESTNET, &TESTNET4, &SIGNET, &REGTEST];

fn random_key(rng: &mut Rng) -> Key {
    let compressed = rng.one_in(2);
    Key::generate(compressed, |out| {
        *out = rng.array();
        Ok::<(), ()>(())
    })
    .unwrap()
}

/// A destination that is the one its own script and address give back.
fn random_destination(rng: &mut Rng) -> Destination {
    match rng.below(7) {
        0 => Destination::PubKeyHash(rng.array()),
        1 => Destination::ScriptHash(rng.array()),
        2 => Destination::WitnessV0KeyHash(rng.array()),
        3 => Destination::WitnessV0ScriptHash(rng.array()),
        4 => Destination::WitnessV1Taproot(XOnlyPubKey(rng.array())),
        5 => Destination::PayToAnchor,
        _ => {
            let version = u8::try_from(1 + rng.below(16)).unwrap();
            let mut len = 2 + rng.below(39);
            if version == 1 && len == 32 {
                len = 33;
            }
            let mut program = rng.bytes(len);
            if len == 2 {
                program[0] = 0xff;
            }
            Destination::WitnessUnknown(WitnessUnknown::new(version, program).unwrap())
        }
    }
}

#[test]
fn addresses_and_scripts_round_trip() {
    let mut rng = Rng::new(1);
    for i in 0..4000 {
        let destination = random_destination(&mut rng);
        assert!(is_valid_destination(&destination));
        let script = script_for_destination(&destination);
        assert!(
            extract_destination(&script) == (true, destination.clone()),
            "{i}"
        );
        let params = rng.pick(&CHAINS);
        let address = encode_destination(&destination, params);
        assert!(
            decode_destination(&address, params) == Ok(destination),
            "{i}"
        );
        // Spaces around base58 are skipped (`core:src/base58.cpp`), and nothing else may be there.
        assert!(decode_destination(format!("{address}x"), params).is_err());
    }
}

#[test]
fn private_and_extended_keys_round_trip() {
    let mut rng = Rng::new(2);
    for i in 0..200 {
        let key = random_key(&mut rng);
        let params = rng.pick(&CHAINS);
        let text = encode_secret(&key, params);
        assert_eq!(
            decode_secret(text.expose(), params),
            Some(key.clone()),
            "{i}"
        );
        assert!(decode_destination(text.expose(), params).is_err());

        let der = key.to_der();
        let public = key.pub_key();
        assert_eq!(
            Key::load(der.expose(), &public, &rng.array()),
            Some(key.clone())
        );
        assert!(key.verify_pub_key(&public, &rng.array()));

        let seed_len = 16 + rng.below(49);
        let mut extended = ExtKey::from_seed(&rng.bytes(seed_len)).unwrap();
        for _ in 0..rng.below(4) {
            let child = u32::from_le_bytes(rng.array());
            let next = extended.derive(child).unwrap();
            let public = extended.neuter().derive(child);
            if child & HARDENED_FLAG == 0 {
                assert_eq!(public, Some(next.neuter()));
            } else {
                assert_eq!(public, None);
            }
            extended = next;
        }
        let text = encode_ext_key(&extended, params);
        assert_eq!(
            decode_ext_key(text.expose(), params),
            Some(extended.clone())
        );
        let public = extended.neuter();
        let text = encode_ext_pub_key(&public, params).unwrap();
        assert_eq!(decode_ext_pub_key(text.expose(), params), Some(public));
    }
}

#[test]
fn bip32_from_any_chain_code() {
    // Public and private derivation agree for any key and chain code, and for a compressed key only.
    let mut rng = Rng::new(3);
    for _ in 0..200 {
        let key = random_key(&mut rng);
        let code = ChainCode(rng.array());
        let child = u32::from_le_bytes(rng.array());
        let private = key.derive(child, &code);
        assert_eq!(private.is_some(), key.is_compressed());
        let public = key.pub_key().derive(child, &code);
        assert_eq!(
            public.is_some(),
            key.is_compressed() && child & HARDENED_FLAG == 0
        );
        if let (Some((private, private_code)), Some((public, public_code, _))) = (private, public) {
            assert_eq!(private.pub_key(), public);
            assert!(private_code == public_code);
        }
    }
}

#[test]
fn ecdsa_signatures() {
    let mut rng = Rng::new(4);
    for i in 0..300 {
        let key = random_key(&mut rng);
        let public = key.pub_key();
        let hash: [u8; 32] = rng.array();
        let grind = !rng.one_in(3);
        let signature = key
            .sign_with(&hash, grind, u32::try_from(rng.below(5)).unwrap())
            .unwrap();
        assert!(public.verify(&hash, &signature), "{i}");
        assert!(!grind || signature.len() <= 70);
        assert!(PubKey::check_low_s(&signature));
        let mut with_type = signature.clone();
        with_type.push(*rng.pick(&[1, 2, 3, 0x81, 0x82, 0x83]));
        assert!(is_valid_signature_encoding(&with_type));
        assert!(is_low_der_signature(&with_type));
        assert!(is_defined_hashtype_signature(&with_type));

        let mut other = hash;
        other[rng.below(32)] ^= 1 << rng.below(8);
        assert!(!public.verify(&other, &signature));
        assert!(!random_key(&mut rng).pub_key().verify(&hash, &signature));

        let compact = key.sign_compact(&hash).unwrap();
        assert_eq!(PubKey::recover_compact(&hash, &compact), Some(public));
        assert_ne!(PubKey::recover_compact(&other, &compact), Some(public));

        // The lax reader takes a signature however long its lengths and padding are written
        // (`core:src/pubkey.cpp:45-185`).
        let r_len = usize::from(signature[3]);
        let (r, s) = (&signature[4..4 + r_len], &signature[6 + r_len..]);
        let mut lax = vec![0x30, 0x80 + u8::try_from(rng.below(5)).unwrap()];
        lax.extend(vec![0xee; usize::from(lax[1] - 0x80)]);
        for number in [r, s] {
            let zeroes = rng.below(40);
            lax.extend_from_slice(&[0x02, 0x82, 0]);
            lax.push(u8::try_from(zeroes + number.len()).unwrap());
            lax.extend(vec![0; zeroes]);
            lax.extend_from_slice(number);
        }
        lax.extend(rng.bytes(i % 4));
        assert!(public.verify(&hash, &lax), "{i}");
        assert!(!is_valid_signature_encoding(&lax));
    }
}

#[test]
fn schnorr_signatures() {
    let mut rng = Rng::new(5);
    for _ in 0..100 {
        let key = random_key(&mut rng);
        let public = XOnlyPubKey::from_pub_key(&key.pub_key()).unwrap();
        let hash: [u8; 32] = rng.array();
        let root: [u8; 32] = rng.array();
        let signature = key.sign_schnorr(&hash, None, &rng.array()).unwrap();
        assert!(public.verify_schnorr(&hash, &signature));
        let (output, parity) = public.create_tap_tweak(Some(&root)).unwrap();
        assert!(output.check_tap_tweak(&public, &root, parity));
        assert!(!output.check_tap_tweak(&public, &root, !parity));
        assert!(!public.check_tap_tweak(&output, &root, parity));
        let tweaked = key.sign_schnorr(&hash, Some(&root), &rng.array()).unwrap();
        assert!(output.verify_schnorr(&hash, &tweaked));
        assert!(!output.verify_schnorr(&hash, &signature));
        let mut wrong = tweaked;
        wrong[rng.below(64)] ^= 1 << rng.below(8);
        assert!(!output.verify_schnorr(&hash, &wrong));
    }
}

/// The characters of the data part (`core:src/bech32.cpp`).
const BECH32_CHARS: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

/// The positions at which one other character makes the text valid, with either checksum.
fn one_error_corrections(text: &str) -> Vec<usize> {
    let start = text.rfind('1').unwrap() + 1;
    let mut found = Vec::new();
    for position in start..text.len() {
        let mut candidate = text.as_bytes().to_vec();
        if BECH32_CHARS.iter().any(|&c| {
            candidate[position] = c;
            c != text.as_bytes()[position] && bech32::decode(&candidate).is_some()
        }) {
            found.push(position);
        }
    }
    found
}

#[test]
fn located_errors_are_corrections() {
    let mut rng = Rng::new(6);
    let (mut singles, mut exact) = (0, 0);
    for i in 0..60 {
        let destination = loop {
            let destination = random_destination(&mut rng);
            if script_for_destination(&destination)
                .witness_program()
                .is_some()
            {
                break destination;
            }
        };
        let address = encode_destination(&destination, CHAINS[rng.below(5)]);
        let start = address.rfind('1').unwrap() + 1;
        let errors = 1 + rng.below(2);
        let mut bytes = address.clone().into_bytes();
        let mut positions = Vec::new();
        while positions.len() < errors {
            let position = start + rng.below(bytes.len() - start);
            let c = *rng.pick(BECH32_CHARS);
            if !positions.contains(&position) && bytes[position] != c {
                bytes[position] = c;
                positions.push(position);
            }
        }
        positions.sort_unstable();
        let text = String::from_utf8(bytes).unwrap();
        assert!(bech32::decode(&text).is_none(), "{i}");
        let (message, locations) = bech32::locate_errors(&text);
        assert!(message.starts_with("Invalid Bech32"), "{i} {message}");
        let corrections = one_error_corrections(&text);
        if errors == 1 {
            assert!(corrections.contains(&positions[0]), "{i}");
        }
        if corrections.is_empty() {
            // Two errors: some pair of characters at the two positions makes the text valid.
            assert_eq!(locations.len(), 2, "{i}");
            let mut candidate = text.as_bytes().to_vec();
            let corrected = BECH32_CHARS.iter().any(|&a| {
                candidate[locations[0]] = a;
                BECH32_CHARS.iter().any(|&b| {
                    candidate[locations[1]] = b;
                    bech32::decode(&candidate).is_some()
                })
            });
            assert!(corrected, "{i}");
            // The other checksum may have a correction with two errors as well, and be the first.
            exact += usize::from(locations == positions);
        } else {
            assert_eq!(locations.len(), 1, "{i}");
            assert!(corrections.contains(&locations[0]), "{i}");
            singles += 1;
        }
    }
    assert!(singles > 10 && exact > 10, "{singles} {exact}");
}

fn random_transaction(rng: &mut Rng) -> Transaction {
    let mut transaction = Transaction {
        version: u32::from_le_bytes(rng.array()),
        lock_time: u32::from_le_bytes(rng.array()),
        ..Transaction::default()
    };
    for _ in 0..1 + rng.below(4) {
        let script_len = rng.below(300);
        let mut input = TxIn {
            prevout: OutPoint {
                txid: Txid(rng.array()),
                index: u32::from_le_bytes(rng.array()),
            },
            script_sig: Script::from(rng.bytes(script_len)),
            sequence: u32::from_le_bytes(rng.array()),
            witness: Vec::new(),
        };
        if rng.one_in(2) {
            for _ in 0..rng.below(4) {
                let len = rng.below(300);
                input.witness.push(rng.bytes(len));
            }
        }
        transaction.inputs.push(input);
    }
    for _ in 0..rng.below(4) {
        let len = rng.below(50);
        transaction.outputs.push(TxOut {
            value: i64::from_le_bytes(rng.array()),
            script_pub_key: Script::from(rng.bytes(len)),
        });
    }
    transaction
}

#[test]
fn transactions_round_trip() {
    let mut rng = Rng::new(7);
    for i in 0..1000 {
        let transaction = random_transaction(&mut rng);
        let bytes = transaction.to_bytes();
        let mut reader = Reader::new(&bytes);
        assert!(
            Transaction::unserialize(&mut reader, true).as_ref() == Ok(&transaction),
            "{i}"
        );
        assert!(reader.is_empty());
        assert_eq!(transaction.total_size(), bytes.len());
        assert!(decode_tx(&bytes, false, true).as_ref() == Some(&transaction));
        assert_eq!(
            transaction.has_witness(),
            transaction.txid().0 != transaction.wtxid().0
        );
        let text = transaction.txid().to_string();
        assert!(Txid::from_hex(&text) == Some(transaction.txid()));
    }
}

#[test]
fn numbers_of_scripts_round_trip() {
    let mut rng = Rng::new(8);
    for _ in 0..2000 {
        let value = i64::from(i32::from_le_bytes(rng.array())) >> rng.below(31);
        if value.unsigned_abs() > 0x7fff_ffff {
            continue;
        }
        let bytes = script_num_to_bytes(value);
        assert_eq!(script_num_from_bytes(&bytes, true), Ok(value));
    }
}

/// Text that looks like what the decoders take.
fn random_text(rng: &mut Rng) -> Vec<u8> {
    let len = rng.below(130);
    match rng.below(4) {
        0 => rng.bytes(len),
        1 => {
            let mut text = rng
                .pick(&["bc1", "BC1", "bcrt1", "tb1", "bc"])
                .as_bytes()
                .to_vec();
            for _ in 0..len {
                text.push(*rng.pick(BECH32_CHARS));
            }
            text
        }
        2 => {
            let base58 = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz ";
            (0..len).map(|_| *rng.pick(base58)).collect()
        }
        _ => {
            let path = b"m/0123456789h'";
            (0..len % 20).map(|_| *rng.pick(path)).collect()
        }
    }
}

#[test]
fn no_input_panics() {
    let mut rng = Rng::new(9);
    for _ in 0..4000 {
        let text = random_text(&mut rng);
        for params in [&MAIN, &REGTEST] {
            let _ = decode_destination(&text, params);
            let _ = decode_secret(&text, params);
            let _ = decode_ext_key(&text, params);
            let _ = decode_ext_pub_key(&text, params);
        }
        let _ = bech32::decode(&text);
        let _ = bech32::locate_errors(&text);
        if let Ok(text) = std::str::from_utf8(&text) {
            let _ = rbw_keys::keypath::parse_hd_keypath(text);
            let _ = rbw_keys::keypath::parse_key_path_element(text);
            let _ = rbw_keys::amount::parse_amount(text);
            let _ = rbw_keys::sighash::sighash_from_str(text);
            let _ = decode_hex_tx(text, true, true);
            let _ = Txid::from_hex(text);
        }

        let len = rng.below(120);
        let bytes = rng.bytes(len);
        let script = Script::from(bytes.clone());
        let _ = solve(&script);
        let _ = match_multi_a(&script);
        let (_, destination) = extract_destination(&script);
        let _ = encode_destination(&destination, &MAIN);
        let _ = script_for_destination(&destination);
        let _ = script.has_valid_ops();
        let _ = script.is_push_only();
        let _ = script_num_from_bytes(&bytes, true);
        let cut = rng.below(len + 1);
        let _ = find_and_delete(&script, &Script::from(&bytes[cut..]));
        let key = PubKey::from_slice(&bytes);
        let _ = (key.is_fully_valid(), key.decompress(), key.id());
        let _ = key.verify(&[1; 32], &bytes);
        let _ = PubKey::recover_compact(&[1; 32], &bytes);
        let _ = PubKey::unserialize(&mut Reader::new(&bytes));
        let _ = PubKey::check_low_s(&bytes);
        let _ = is_valid_signature_encoding(&bytes);
        let _ = is_low_der_signature(&bytes);
        let _ = Key::from_slice(&bytes, true);
        let _ = Key::load_unchecked(&bytes, &key);
        let _ = decode_tx(&bytes, true, true);
        let _ = rbw_keys::KeyOriginInfo::unserialize(&mut Reader::new(&bytes));
        let _ = ExtKey::from_seed(&bytes);
        let _ = ExtKey::decode(&rng.array());
        let _ = ExtPubKey::decode(&rng.array());
        let _ = XOnlyPubKey(rng.array()).create_tap_tweak(None);
        let _ = rbw_keys::taproot::merkle_root(&bytes, &[0; 32]);
    }
}

#[test]
fn mutated_serializations_do_not_panic() {
    let mut rng = Rng::new(10);
    let key = random_key(&mut rng);
    for _ in 0..2000 {
        let transaction = random_transaction(&mut rng);
        let mut bytes = transaction.to_bytes();
        for _ in 0..1 + rng.below(3) {
            let position = rng.below(bytes.len());
            bytes[position] = *rng.pick(&[0, 1, 0xfd, 0xfe, 0xff, 0x80]);
        }
        if let Some(decoded) = decode_tx(&bytes, true, true) {
            assert!(decoded.to_bytes() == bytes);
            let input = rng.below(decoded.inputs.len() + 2);
            let hash_type = i32::from_le_bytes(rng.array());
            let script = Script::from(rng.bytes(20));
            let exists = input < decoded.inputs.len();
            let cache = PrecomputedTransactionData::new(
                &decoded,
                vec![TxOut::default(); decoded.inputs.len()],
                true,
            )
            .unwrap();
            assert_eq!(
                legacy_signature_hash(&script, &decoded, input, hash_type).is_some(),
                exists
            );
            assert_eq!(
                witness_v0_signature_hash(&script, &decoded, input, hash_type, 1, Some(&cache))
                    .is_some(),
                exists
            );
            assert_eq!(
                schnorr_signature_hash(&decoded, input, 0, &cache, None, None).is_some(),
                exists
            );
            let _ = decoded.value_out();
        }

        let mut der = key.to_der().expose().to_vec();
        let position = rng.below(der.len());
        der[position] ^= 1 << rng.below(8);
        der.truncate(rng.below(der.len() + 1));
        let _ = Key::load_unchecked(&der, &key.pub_key());
        let mut signature = key.sign(&rng.array()).unwrap();
        let position = rng.below(signature.len());
        signature[position] ^= 1 << rng.below(8);
        let _ = key.pub_key().verify(&[2; 32], &signature);
    }
}
