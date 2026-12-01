//! `core:src/test/key_tests.cpp`, test by test. `key_ellswift` is not ported: the wallet has no ElligatorSwift keys.

use rbw_keys::hash::{HashWriter, hash256};
use rbw_keys::key_io::{decode_destination, decode_secret};
use rbw_keys::params::MAIN;
use rbw_keys::serialize::{Reader, Sink, write_bytes};
use rbw_keys::{Destination, Key, KeyPair, PubKey, SecretBytes, XOnlyPubKey};

use rbw_coreutil::hex_str;

use crate::rng::Rng;
use crate::vectors::{array, hex};

// `core:src/test/key_tests.cpp:27-36`.
const SECRET_1: &str = "5HxWvvfubhXpYYpS3tJkw6fq9jE9j18THftkZjHHfmFiWtmAbrj";
const SECRET_2: &str = "5KC4ejrDjv152FGwP386VD1i2NYc5KkfSMyv1nGy1VGDxGHqVY3";
const SECRET_1C: &str = "Kwr371tjA9u2rFSMZjTNun2PXXP3WPZu2afRHTcta6KxEUdm1vEw";
const SECRET_2C: &str = "L3Hq7a8FEQwJkW1M2GNKDW28546Vp5miewcCzSqUD9kCAXrJdS3g";
const ADDRESS_1: &str = "1QFqqMUD55ZV3PJEJZtaKCsQmjLT6JkjvJ";
const ADDRESS_2: &str = "1F5y5E5FMc5YzdJtB9hLaUe43GDxEKXENJ";
const ADDRESS_1C: &str = "1NoJrossxPBKfCHuJXT4HadJrXRE9Fxiqs";
const ADDRESS_2C: &str = "1CRj2HyM1CXWzHAXLQtiGLyggNT9WQqsDs";
const ADDRESS_BAD: &str = "1HV9Lc3sNHZxwj4Zk6fB38tEmBryq2cBiF";

// `core:src/test/key_tests.cpp:152`, `:157`, `:161-162`, `:166-167`.
const DETERMINISTIC_1: &str = "304402205dbbddda71772d95ce91cd2d14b592cfbc1dd0aabd6a394b6c2d377bbe59d31d022014ddda21494a4e221f0824f0b8b924c43fa43c0ad57dccdaa11f81a6bd4582f6";
const DETERMINISTIC_2: &str = "3044022052d8a32079c11e79db95af63bb9600c5b04f21a9ca33dc129c2bfa8ac9dc1cd5022061d8ae5e0f6c1a16bde3719c64c2fd70e404b6428ab9a69566962e8771b5944d";
const DETERMINISTIC_COMPACT_1: &str = "1c5dbbddda71772d95ce91cd2d14b592cfbc1dd0aabd6a394b6c2d377bbe59d31d14ddda21494a4e221f0824f0b8b924c43fa43c0ad57dccdaa11f81a6bd4582f6";
const DETERMINISTIC_COMPACT_1C: &str = "205dbbddda71772d95ce91cd2d14b592cfbc1dd0aabd6a394b6c2d377bbe59d31d14ddda21494a4e221f0824f0b8b924c43fa43c0ad57dccdaa11f81a6bd4582f6";
const DETERMINISTIC_COMPACT_2: &str = "1c52d8a32079c11e79db95af63bb9600c5b04f21a9ca33dc129c2bfa8ac9dc1cd561d8ae5e0f6c1a16bde3719c64c2fd70e404b6428ab9a69566962e8771b5944d";
const DETERMINISTIC_COMPACT_2C: &str = "2052d8a32079c11e79db95af63bb9600c5b04f21a9ca33dc129c2bfa8ac9dc1cd561d8ae5e0f6c1a16bde3719c64c2fd70e404b6428ab9a69566962e8771b5944d";

/// `core:src/test/key_tests.cpp:261-277`: a key, a message, a signature, and whether it is one.
const BIP340_VERIFY: [([&str; 3], bool); 15] = [
    (
        [
            "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0",
        ],
        true,
    ),
    (
        [
            "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
            "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
            "6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE33418906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A",
        ],
        true,
    ),
    (
        [
            "DD308AFEC5777E13121FA72B9CC1B7CC0139715309B086C960E18FD969774EB8",
            "7E2D58D8B3BCDF1ABADEC7829054F90DDA9805AAB56C77333024B9D0A508B75C",
            "5831AAEED7B44BB74E5EAB94BA9D4294C49BCF2A60728D8B4C200F50DD313C1BAB745879A5AD954A72C45A91C3A51D3C7ADEA98D82F8481E0E1E03674A6F3FB7",
        ],
        true,
    ),
    (
        [
            "25D1DFF95105F5253C4022F628A996AD3A0D95FBF21D468A1B33F8C160D8F517",
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
            "7EB0509757E246F19449885651611CB965ECC1A187DD51B64FDA1EDC9637D5EC97582B9CB13DB3933705B32BA982AF5AF25FD78881EBB32771FC5922EFC66EA3",
        ],
        true,
    ),
    (
        [
            "D69C3509BB99E412E68B0FE8544E72837DFA30746D8BE2AA65975F29D22DC7B9",
            "4DF3C3F68FCC83B27E9D42C90431A72499F17875C81A599B566C9889B9696703",
            "00000000000000000000003B78CE563F89A0ED9414F5AA28AD0D96D6795F9C6376AFB1548AF603B3EB45C9F8207DEE1060CB71C04E80F593060B07D28308D7F4",
        ],
        true,
    ),
    (
        [
            "EEFDEA4CDB677750A420FEE807EACF21EB9898AE79B9768766E4FAA04A2D4A34",
            "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
            "6CFF5C3BA86C69EA4B7376F31A9BCB4F74C1976089B2D9963DA2E5543E17776969E89B4C5564D00349106B8497785DD7D1D713A8AE82B32FA79D5F7FC407D39B",
        ],
        false,
    ),
    (
        [
            "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
            "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
            "FFF97BD5755EEEA420453A14355235D382F6472F8568A18B2F057A14602975563CC27944640AC607CD107AE10923D9EF7A73C643E166BE5EBEAFA34B1AC553E2",
        ],
        false,
    ),
    (
        [
            "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
            "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
            "1FA62E331EDBC21C394792D2AB1100A7B432B013DF3F6FF4F99FCB33E0E1515F28890B3EDB6E7189B630448B515CE4F8622A954CFE545735AAEA5134FCCDB2BD",
        ],
        false,
    ),
    (
        [
            "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
            "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
            "6CFF5C3BA86C69EA4B7376F31A9BCB4F74C1976089B2D9963DA2E5543E177769961764B3AA9B2FFCB6EF947B6887A226E8D7C93E00C5ED0C1834FF0D0C2E6DA6",
        ],
        false,
    ),
    (
        [
            "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
            "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
            "0000000000000000000000000000000000000000000000000000000000000000123DDA8328AF9C23A94C1FEECFD123BA4FB73476F0D594DCB65C6425BD186051",
        ],
        false,
    ),
    (
        [
            "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
            "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
            "00000000000000000000000000000000000000000000000000000000000000017615FBAF5AE28864013C099742DEADB4DBA87F11AC6754F93780D5A1837CF197",
        ],
        false,
    ),
    (
        [
            "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
            "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
            "4A298DACAE57395A15D0795DDBFD1DCB564DA82B0F269BC70A74F8220429BA1D69E89B4C5564D00349106B8497785DD7D1D713A8AE82B32FA79D5F7FC407D39B",
        ],
        false,
    ),
    (
        [
            "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
            "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F69E89B4C5564D00349106B8497785DD7D1D713A8AE82B32FA79D5F7FC407D39B",
        ],
        false,
    ),
    (
        [
            "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
            "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
            "6CFF5C3BA86C69EA4B7376F31A9BCB4F74C1976089B2D9963DA2E5543E177769FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141",
        ],
        false,
    ),
    (
        [
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC30",
            "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
            "6CFF5C3BA86C69EA4B7376F31A9BCB4F74C1976089B2D9963DA2E5543E17776969E89B4C5564D00349106B8497785DD7D1D713A8AE82B32FA79D5F7FC407D39B",
        ],
        false,
    ),
];

/// `core:src/test/key_tests.cpp:286-291`: a private key, its public key, auxiliary randomness, a message, the signature.
const BIP340_SIGN: [[&str; 5]; 4] = [
    [
        "0000000000000000000000000000000000000000000000000000000000000003",
        "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0",
    ],
    [
        "B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF",
        "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
        "0000000000000000000000000000000000000000000000000000000000000001",
        "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
        "6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE33418906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A",
    ],
    [
        "C90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B14E5C9",
        "DD308AFEC5777E13121FA72B9CC1B7CC0139715309B086C960E18FD969774EB8",
        "C87AA53824B4D7AE2EB035A2B5BBBCCC080E76CDC6D1692C4B0B62D798E6D906",
        "7E2D58D8B3BCDF1ABADEC7829054F90DDA9805AAB56C77333024B9D0A508B75C",
        "5831AAEED7B44BB74E5EAB94BA9D4294C49BCF2A60728D8B4C200F50DD313C1BAB745879A5AD954A72C45A91C3A51D3C7ADEA98D82F8481E0E1E03674A6F3FB7",
    ],
    [
        "0B432B2677937381AEF05BB02A66ECD012773062CF3FA2549E44F58ED2401710",
        "25D1DFF95105F5253C4022F628A996AD3A0D95FBF21D468A1B33F8C160D8F517",
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
        "7EB0509757E246F19449885651611CB965ECC1A187DD51B64FDA1EDC9637D5EC97582B9CB13DB3933705B32BA982AF5AF25FD78881EBB32771FC5922EFC66EA3",
    ],
];

/// `core:src/test/key_tests.cpp:364`.
const GENERATOR: &str = "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";

fn secret(text: &str) -> Key {
    decode_secret(text, &MAIN).expect("a key")
}

#[test]
fn key_test1() {
    let keys = [SECRET_1, SECRET_2, SECRET_1C, SECRET_2C].map(secret);
    let compressed = [false, false, true, true];
    let pub_keys = [0, 1, 2, 3].map(|i: usize| keys[i].pub_key());
    for (key, compressed) in keys.iter().zip(compressed) {
        assert_eq!(key.is_compressed(), compressed);
    }
    assert!(decode_secret(ADDRESS_BAD, &MAIN).is_none());

    for (i, key) in keys.iter().enumerate() {
        for (j, pub_key) in pub_keys.iter().enumerate() {
            assert_eq!(key.verify_pub_key(pub_key, &[7; 8]), i == j, "{i} {j}");
        }
    }

    for (address, pub_key) in [ADDRESS_1, ADDRESS_2, ADDRESS_1C, ADDRESS_2C]
        .iter()
        .zip(&pub_keys)
    {
        assert_eq!(
            decode_destination(address, &MAIN).unwrap(),
            Destination::pub_key_hash(pub_key)
        );
    }

    for n in 0..16 {
        let hash = hash256(format!("Very secret message {n}: 11").as_bytes());
        for (i, key) in keys.iter().enumerate() {
            let signature = key.sign(&hash).unwrap();
            for (j, pub_key) in pub_keys.iter().enumerate() {
                // The keys 0 and 2, and 1 and 3, are the same number.
                assert_eq!(pub_key.verify(&hash, &signature), i % 2 == j % 2, "{i} {j}");
            }
            let compact = key.sign_compact(&hash).unwrap();
            assert_eq!(
                PubKey::recover_compact(&hash, &compact).unwrap(),
                pub_keys[i]
            );
        }
    }

    // "test deterministic signing"
    let hash = hash256(b"Very deterministic message");
    let [key1, key2, key1c, key2c] = &keys;
    for (key, expected) in [
        (key1, DETERMINISTIC_1),
        (key1c, DETERMINISTIC_1),
        (key2, DETERMINISTIC_2),
        (key2c, DETERMINISTIC_2),
    ] {
        assert_eq!(hex_str(&key.sign(&hash).unwrap()), expected);
    }
    for (key, expected) in [
        (key1, DETERMINISTIC_COMPACT_1),
        (key1c, DETERMINISTIC_COMPACT_1C),
        (key2, DETERMINISTIC_COMPACT_2),
        (key2c, DETERMINISTIC_COMPACT_2C),
    ] {
        assert_eq!(hex_str(&key.sign_compact(&hash).unwrap()), expected);
    }
}

#[test]
fn key_signature_tests() {
    let key = secret(SECRET_1);
    let hash = hash256(b"A message to be signed");
    // "When entropy is specified, we should see at least one high R signature within 20 signatures"
    assert!((1..=20).any(|i| {
        let signature = key.sign_with(&hash, false, i).unwrap();
        signature[3] == 0x21 && signature[4] == 0
    }));

    let mut found_small = false;
    for i in 0..256 {
        let hash = hash256(format!("A message to be signed{i}").as_bytes());
        let signature = key.sign(&hash).unwrap();
        assert!(signature[3] <= 32 && signature.len() <= 70, "{i}");
        found_small |= signature.len() < 70;
    }
    assert!(found_small);
}

#[test]
fn sign_without_grinding() {
    // Ours: without `grind` and `test_case`, the nonce is RFC 6979's without extra entropy, so a signature is the one
    // with grinding exactly when that one was low R at the first try (`core:src/key.cpp:210-236`).
    let key = secret(SECRET_1);
    let (mut same, mut other) = (0, 0);
    for i in 0..64 {
        let hash = hash256(format!("ungrinded {i}").as_bytes());
        let plain = key.sign_with(&hash, false, 0).unwrap();
        let ground = key.sign_with(&hash, true, 0).unwrap();
        assert!(key.pub_key().verify(&hash, &plain));
        let low = plain[3] <= 32;
        assert_eq!(plain == ground, low, "{i}");
        if low {
            same += 1;
        } else {
            other += 1;
            // Grinding starts at counter 1, which is `test_case` 1 without it.
            let mut counter = 1;
            let found = loop {
                let candidate = key.sign_with(&hash, false, counter).unwrap();
                if candidate[3] <= 32 {
                    break candidate;
                }
                counter += 1;
            };
            assert_eq!(found, ground, "{i}");
        }
    }
    assert!(same > 10 && other > 10, "{same} {other}");
}

fn unserialize_pub_key(data: &[u8]) -> PubKey {
    let mut stream = Vec::new();
    write_bytes(&mut stream, data);
    let mut reader = Reader::new(&stream);
    let key = PubKey::unserialize(&mut reader).unwrap();
    assert!(reader.is_empty());
    key
}

fn check_pub_key_round_trip(key: &PubKey) {
    let mut stream = Vec::new();
    key.serialize(&mut stream);
    assert_eq!(
        PubKey::unserialize(&mut Reader::new(&stream)).unwrap(),
        *key
    );
}

#[test]
fn pubkey_unserialize() {
    for header in 2u8..=7 {
        let key = unserialize_pub_key(&[0x02]);
        assert!(!key.is_valid());
        check_pub_key_round_trip(&key);
        let len = match header {
            2 | 3 => 33,
            4 | 6 | 7 => 65,
            _ => 0,
        };
        let key = unserialize_pub_key(&vec![header; len]);
        check_pub_key_round_trip(&key);
        assert_eq!(key.is_valid(), header != 5, "{header}");
    }
}

#[test]
fn bip340_test_vectors() {
    for (i, ([key, message, signature], valid)) in BIP340_VERIFY.iter().enumerate() {
        assert_eq!(
            XOnlyPubKey(array(key)).verify_schnorr(&array(message), &array(signature)),
            *valid,
            "{i}"
        );
    }

    let mut rng = Rng::new(340);
    for [secret, public, aux, message, expected] in BIP340_SIGN {
        let key = Key::from_slice(&hex(secret), true).unwrap();
        let public = XOnlyPubKey(array(public));
        let (aux, message): ([u8; 32], [u8; 32]) = (array(aux), array(message));
        let expected: [u8; 64] = array(expected);
        assert_eq!(XOnlyPubKey::from_pub_key(&key.pub_key()), Some(public));
        assert_eq!(key.sign_schnorr(&message, None, &aux).unwrap(), expected);
        assert!(public.verify_schnorr(&message, &expected));
        let pair = key.key_pair(None).unwrap();
        assert_eq!(pair.x_only_pub_key(), public);
        assert_eq!(pair.sign_schnorr(&message, &aux).unwrap(), expected);

        for i in 0..10 {
            let root: [u8; 32] = if i == 0 { [0; 32] } else { rng.array() };
            let (tweaked, parity) = public
                .create_tap_tweak((i > 0).then_some(&root))
                .expect("a tweak");
            assert!(tweaked.check_tap_tweak(&public, &root, parity) || i == 0);
            let aux: [u8; 32] = rng.array();
            let signature = key.sign_schnorr(&message, Some(&root), &aux).unwrap();
            assert!(tweaked.verify_schnorr(&message, &signature));
            let pair = KeyPair::new(&key, Some(&root)).unwrap();
            assert_eq!(pair.x_only_pub_key(), tweaked);
            let signature = pair.sign_schnorr(&message, &aux).unwrap();
            assert!(tweaked.verify_schnorr(&message, &signature));
            assert!(!public.verify_schnorr(&message, &signature));
        }
    }
}

#[test]
fn bip341_test_h() {
    let mut hasher = HashWriter::new();
    hasher.put(&hex(GENERATOR));
    assert_eq!(XOnlyPubKey::NUMS_H, XOnlyPubKey(hasher.get_sha256()));
    assert!(XOnlyPubKey::NUMS_H.is_fully_valid());
}

#[test]
fn key_schnorr_tweak_smoke_test() {
    // Core compares the tweak of its key with that of libsecp256k1's. Here the output key of the pair, which
    // libsecp256k1 computes from the private key, is that of the public key's tweak.
    let mut rng = Rng::new(371);
    for _ in 0..32 {
        let key = Key::from_slice(&rng.bytes(32), true).unwrap();
        let root: [u8; 32] = rng.array();
        let public = XOnlyPubKey::from_pub_key(&key.pub_key()).unwrap();
        let (tweaked, _) = public.create_tap_tweak(Some(&root)).unwrap();
        assert_eq!(key.key_pair(Some(&root)).unwrap().x_only_pub_key(), tweaked);
        assert_ne!(
            public.tap_tweak_hash(Some(&root)),
            public.tap_tweak_hash(None)
        );
    }
}

// The rest is ours.

#[test]
fn only_numbers_below_the_order_are_keys() {
    let order: [u8; 32] = array("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
    let mut below = order;
    below[31] -= 1;
    let mut above = order;
    above[31] += 1;
    let mut one = [0; 32];
    one[31] = 1;
    for (bytes, valid) in [
        ([0; 32], false),
        (one, true),
        (below, true),
        (order, false),
        (above, false),
        ([0xff; 32], false),
    ] {
        assert_eq!(Key::from_slice(&bytes, true).is_some(), valid);
    }
    assert!(Key::from_slice(&one[1..], true).is_none());
    assert!(Key::from_slice(&[one.as_slice(), &[0]].concat(), true).is_none());
    assert!(Key::from_slice(&[], true).is_none());
    // Core's `operator==` (`core:src/key.h:99-104`): the same bytes and the same compression.
    let key = |compressed| Key::from_slice(&one, compressed).unwrap();
    assert_eq!(key(true), key(true));
    assert_ne!(key(true), key(false));
    assert_ne!(key(true), Key::from_slice(&below, true).unwrap());
}

#[test]
fn generate_draws_until_there_is_a_key() {
    let mut draws = [[0; 32], [0xff; 32], [9; 32], [8; 32]].into_iter();
    let key = Key::generate(true, |out| {
        *out = draws.next().ok_or(())?;
        Ok::<(), ()>(())
    })
    .unwrap();
    assert_eq!(key, Key::from_slice(&[9; 32], true).unwrap());
    assert_eq!(draws.len(), 1);
    assert_eq!(Key::generate(true, |_| Err("no bytes")), Err("no bytes"));
}

#[test]
fn der_forms() {
    for (text, size) in [
        (SECRET_1, rbw_keys::key::SIZE),
        (SECRET_2, rbw_keys::key::SIZE),
        (SECRET_1C, rbw_keys::key::COMPRESSED_SIZE),
        (SECRET_2C, rbw_keys::key::COMPRESSED_SIZE),
    ] {
        let key = secret(text);
        let der: SecretBytes = key.to_der();
        assert_eq!(der.expose().len(), size);
        assert_eq!(
            Key::load(der.expose(), &key.pub_key(), &[1; 8]).unwrap(),
            key
        );
        assert_eq!(
            Key::load_unchecked(der.expose(), &key.pub_key()).unwrap(),
            key
        );
        // Another key's public key is only refused by the check.
        let other = Key::from_slice(&[3; 32], key.is_compressed()).unwrap();
        assert!(Key::load(der.expose(), &other.pub_key(), &[1; 8]).is_none());
        assert!(Key::load_unchecked(der.expose(), &other.pub_key()).is_some());
        // Every shorter text is refused: the sequence says how long it is.
        for len in 0..der.expose().len() {
            assert!(
                Key::load_unchecked(&der.expose()[..len], &key.pub_key()).is_none(),
                "{len}"
            );
        }
        // Bytes behind it are not looked at (`core:src/key.cpp:40-85`), nor is anything from the parameters on.
        let mut longer = der.expose().to_vec();
        longer.push(0);
        assert!(Key::load_unchecked(&longer, &key.pub_key()).is_some());
        let mut other = der.expose().to_vec();
        for byte in other.iter_mut().skip(48) {
            *byte = 0;
        }
        assert!(Key::load_unchecked(&other, &key.pub_key()).is_some());
    }
}

#[test]
fn hybrid_and_invalid_public_keys() {
    let key = secret(SECRET_1);
    let full = key.pub_key();
    assert!(full.is_fully_valid() && full.is_valid_non_hybrid() && !full.is_compressed());
    let odd = full.as_bytes()[64] & 1;
    let mut hybrid = full.as_bytes().to_vec();
    hybrid[0] = 6 + odd;
    let hybrid_key = PubKey::from_slice(&hybrid);
    // libsecp256k1 reads a hybrid key whose header has the right parity, and Core verifies with it.
    assert!(hybrid_key.is_valid() && !hybrid_key.is_valid_non_hybrid());
    assert!(hybrid_key.is_fully_valid());
    let hash = [5; 32];
    let signature = key.sign(&hash).unwrap();
    assert!(hybrid_key.verify(&hash, &signature));
    assert_ne!(hybrid_key.id(), full.id());
    assert_eq!(hybrid_key.decompress(), Some(full));
    hybrid[0] = 7 - odd;
    let wrong = PubKey::from_slice(&hybrid);
    assert!(wrong.is_valid() && !wrong.is_fully_valid());
    assert!(!wrong.verify(&hash, &signature));
    assert_eq!(wrong.decompress(), None);

    // An X that is not a point's: valid, and not fully valid.
    let off_curve = PubKey::from_slice(&[[2].as_slice(), &[0; 32]].concat());
    assert!(off_curve.is_valid() && !off_curve.is_fully_valid());
    assert_eq!(off_curve.decompress(), None);
    assert!(!XOnlyPubKey([0; 32]).is_fully_valid());
    assert!(XOnlyPubKey([0; 32]).is_null());
    assert!(XOnlyPubKey([0; 32]).create_tap_tweak(None).is_none());

    let compressed = secret(SECRET_1C).pub_key();
    assert_eq!(compressed.decompress(), Some(full));
    let x_only = XOnlyPubKey::from_pub_key(&compressed).unwrap();
    assert_eq!(XOnlyPubKey::from_pub_key(&full), Some(x_only));
    assert!(x_only.pub_keys().contains(&compressed));
    assert!(x_only.key_ids().contains(&compressed.id()));
    assert_eq!(x_only.even_pub_key().as_bytes()[0], 2);
    assert_eq!(XOnlyPubKey::from_pub_key(&PubKey::INVALID), None);
}

#[test]
fn high_s_signatures_verify_and_are_not_low() {
    // `core:src/pubkey.cpp:283-298`: S is normalized before the check; `CheckLowS` is the other rule.
    let order: [u8; 32] = array("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
    let key = secret(SECRET_2C);
    let hash = [0x77; 32];
    let signature = key.sign(&hash).unwrap();
    assert!(PubKey::check_low_s(&signature));
    let r_len = usize::from(signature[3]);
    let s = &signature[4 + r_len + 2..];
    let mut wide = [0u8; 32];
    wide[32 - s.len()..].copy_from_slice(s);
    // order - s
    let mut high = [0u8; 33];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let mut digit = i16::from(order[i]) - i16::from(wide[i]) - borrow;
        borrow = i16::from(digit < 0);
        if digit < 0 {
            digit += 256;
        }
        high[i + 1] = u8::try_from(digit).unwrap();
    }
    let mut der = vec![0x30, u8::try_from(2 + r_len + 2 + 33).unwrap()];
    der.extend_from_slice(&signature[2..4 + r_len]);
    der.extend_from_slice(&[2, 33]);
    der.extend_from_slice(&high);
    assert!(!PubKey::check_low_s(&der));
    assert!(key.pub_key().verify(&hash, &der));
    assert!(!key.pub_key().verify(&[0x78; 32], &der));
}

#[test]
fn randomizing_the_context_changes_no_result() {
    let key = secret(SECRET_1);
    let hash = [1; 32];
    let before = key.sign(&hash).unwrap();
    rbw_keys::key::randomize_context(&[0x5a; 32]);
    assert_eq!(key.sign(&hash).unwrap(), before);
    assert_eq!(key.pub_key(), secret(SECRET_1).pub_key());
}
