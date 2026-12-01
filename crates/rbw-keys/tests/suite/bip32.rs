//! `core:src/test/bip32_tests.cpp`, test by test.

use rbw_keys::bip32::HARDENED_FLAG;
use rbw_keys::key_io::{decode_ext_key, decode_ext_pub_key, encode_ext_key, encode_ext_pub_key};
use rbw_keys::keypath::{has_hardened_derivation, parse_hd_keypath};
use rbw_keys::params::{MAIN, REGTEST, SIGNET, TESTNET, TESTNET4};
use rbw_keys::{ExtKey, KeyOriginInfo, derive_ext_key};

use crate::vectors::hex;

/// A seed, and from the master on: the public key, the private key, and the index that is derived next.
struct TestVector {
    seed: &'static str,
    derivations: &'static [(&'static str, &'static str, u32)],
}

/// `test1` (`core:src/test/bip32_tests.cpp:42`).
const TEST_1: TestVector = TestVector {
    seed: "000102030405060708090a0b0c0d0e0f",
    derivations: &[
        (
            "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8",
            "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
            HARDENED_FLAG,
        ),
        (
            "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw",
            "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7",
            1,
        ),
        (
            "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ",
            "xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs",
            HARDENED_FLAG | 2,
        ),
        (
            "xpub6D4BDPcP2GT577Vvch3R8wDkScZWzQzMMUm3PWbmWvVJrZwQY4VUNgqFJPMM3No2dFDFGTsxxpG5uJh7n7epu4trkrX7x7DogT5Uv6fcLW5",
            "xprv9z4pot5VBttmtdRTWfWQmoH1taj2axGVzFqSb8C9xaxKymcFzXBDptWmT7FwuEzG3ryjH4ktypQSAewRiNMjANTtpgP4mLTj34bhnZX7UiM",
            2,
        ),
        (
            "xpub6FHa3pjLCk84BayeJxFW2SP4XRrFd1JYnxeLeU8EqN3vDfZmbqBqaGJAyiLjTAwm6ZLRQUMv1ZACTj37sR62cfN7fe5JnJ7dh8zL4fiyLHV",
            "xprvA2JDeKCSNNZky6uBCviVfJSKyQ1mDYahRjijr5idH2WwLsEd4Hsb2Tyh8RfQMuPh7f7RtyzTtdrbdqqsunu5Mm3wDvUAKRHSC34sJ7in334",
            1_000_000_000,
        ),
        (
            "xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy",
            "xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76",
            0,
        ),
    ],
};

/// `test2` (`core:src/test/bip32_tests.cpp:63`).
const TEST_2: TestVector = TestVector {
    seed: "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542",
    derivations: &[
        (
            "xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB",
            "xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U",
            0,
        ),
        (
            "xpub69H7F5d8KSRgmmdJg2KhpAK8SR3DjMwAdkxj3ZuxV27CprR9LgpeyGmXUbC6wb7ERfvrnKZjXoUmmDznezpbZb7ap6r1D3tgFxHmwMkQTPH",
            "xprv9vHkqa6EV4sPZHYqZznhT2NPtPCjKuDKGY38FBWLvgaDx45zo9WQRUT3dKYnjwih2yJD9mkrocEZXo1ex8G81dwSM1fwqWpWkeS3v86pgKt",
            0xffff_ffff,
        ),
        (
            "xpub6ASAVgeehLbnwdqV6UKMHVzgqAG8Gr6riv3Fxxpj8ksbH9ebxaEyBLZ85ySDhKiLDBrQSARLq1uNRts8RuJiHjaDMBU4Zn9h8LZNnBC5y4a",
            "xprv9wSp6B7kry3Vj9m1zSnLvN3xH8RdsPP1Mh7fAaR7aRLcQMKTR2vidYEeEg2mUCTAwCd6vnxVrcjfy2kRgVsFawNzmjuHc2YmYRmagcEPdU9",
            1,
        ),
        (
            "xpub6DF8uhdarytz3FWdA8TvFSvvAh8dP3283MY7p2V4SeE2wyWmG5mg5EwVvmdMVCQcoNJxGoWaU9DCWh89LojfZ537wTfunKau47EL2dhHKon",
            "xprv9zFnWC6h2cLgpmSA46vutJzBcfJ8yaJGg8cX1e5StJh45BBciYTRXSd25UEPVuesF9yog62tGAQtHjXajPPdbRCHuWS6T8XA2ECKADdw4Ef",
            0xffff_fffe,
        ),
        (
            "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL",
            "xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc",
            2,
        ),
        (
            "xpub6FnCn6nSzZAw5Tw7cgR9bi15UV96gLZhjDstkXXxvCLsUXBGXPdSnLFbdpq8p9HmGsApME5hQTZ3emM2rnY5agb9rXpVGyy3bdW6EEgAtqt",
            "xprvA2nrNbFZABcdryreWet9Ea4LvTJcGsqrMzxHx98MMrotbir7yrKCEXw7nadnHM8Dq38EGfSh6dqA9QWTyefMLEcBYJUuekgW4BYPJcr9E7j",
            0,
        ),
    ],
};

/// `test3` (`core:src/test/bip32_tests.cpp:84`).
const TEST_3: TestVector = TestVector {
    seed: "4b381541583be4423346c643850da4b320e46a87ae3d2a4e6da11eba819cd4acba45d239319ac14f863b8d5ab5a0d0c64d2e8a1e7d1457df2e5a3c51c73235be",
    derivations: &[
        (
            "xpub661MyMwAqRbcEZVB4dScxMAdx6d4nFc9nvyvH3v4gJL378CSRZiYmhRoP7mBy6gSPSCYk6SzXPTf3ND1cZAceL7SfJ1Z3GC8vBgp2epUt13",
            "xprv9s21ZrQH143K25QhxbucbDDuQ4naNntJRi4KUfWT7xo4EKsHt2QJDu7KXp1A3u7Bi1j8ph3EGsZ9Xvz9dGuVrtHHs7pXeTzjuxBrCmmhgC6",
            HARDENED_FLAG,
        ),
        (
            "xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y",
            "xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L",
            0,
        ),
    ],
};

/// `test4` (`core:src/test/bip32_tests.cpp:93`).
const TEST_4: TestVector = TestVector {
    seed: "3ddd5602285899a946114506157c7997e5444528f3003f6134712147db19b678",
    derivations: &[
        (
            "xpub661MyMwAqRbcGczjuMoRm6dXaLDEhW1u34gKenbeYqAix21mdUKJyuyu5F1rzYGVxyL6tmgBUAEPrEz92mBXjByMRiJdba9wpnN37RLLAXa",
            "xprv9s21ZrQH143K48vGoLGRPxgo2JNkJ3J3fqkirQC2zVdk5Dgd5w14S7fRDyHH4dWNHUgkvsvNDCkvAwcSHNAQwhwgNMgZhLtQC63zxwhQmRv",
            HARDENED_FLAG,
        ),
        (
            "xpub69AUMk3qDBi3uW1sXgjCmVjJ2G6WQoYSnNHyzkmdCHEhSZ4tBok37xfFEqHd2AddP56Tqp4o56AePAgCjYdvpW2PU2jbUPFKsav5ut6Ch1m",
            "xprv9vB7xEWwNp9kh1wQRfCCQMnZUEG21LpbR9NPCNN1dwhiZkjjeGRnaALmPXCX7SgjFTiCTT6bXes17boXtjq3xLpcDjzEuGLQBM5ohqkao9G",
            HARDENED_FLAG | 1,
        ),
        (
            "xpub6BJA1jSqiukeaesWfxe6sNK9CCGaujFFSJLomWHprUL9DePQ4JDkM5d88n49sMGJxrhpjazuXYWdMf17C9T5XnxkopaeS7jGk1GyyVziaMt",
            "xprv9xJocDuwtYCMNAo3Zw76WENQeAS6WGXQ55RCy7tDJ8oALr4FWkuVoHJeHVAcAqiZLE7Je3vZJHxspZdFHfnBEjHqU5hG1Jaj32dVoS6XLT1",
            0,
        ),
    ],
};

/// `TEST5` (`core:src/test/bip32_tests.cpp:105-122`): none is an extended key.
const TEST_5: [&str; 16] = [
    "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6LBpB85b3D2yc8sfvZU521AAwdZafEz7mnzBBsz4wKY5fTtTQBm",
    "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFGTQQD3dC4H2D5GBj7vWvSQaaBv5cxi9gafk7NF3pnBju6dwKvH",
    "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Txnt3siSujt9RCVYsx4qHZGc62TG4McvMGcAUjeuwZdduYEvFn",
    "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFGpWnsj83BHtEy5Zt8CcDr1UiRXuWCmTQLxEK9vbz5gPstX92JQ",
    "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6N8ZMMXctdiCjxTNq964yKkwrkBJJwpzZS4HS2fxvyYUA4q2Xe4",
    "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFAzHGBP2UuGCqWLTAPLcMtD9y5gkZ6Eq3Rjuahrv17fEQ3Qen6J",
    "xprv9s2SPatNQ9Vc6GTbVMFPFo7jsaZySyzk7L8n2uqKXJen3KUmvQNTuLh3fhZMBoG3G4ZW1N2kZuHEPY53qmbZzCHshoQnNf4GvELZfqTUrcv",
    "xpub661no6RGEX3uJkY4bNnPcw4URcQTrSibUZ4NqJEw5eBkv7ovTwgiT91XX27VbEXGENhYRCf7hyEbWrR3FewATdCEebj6znwMfQkhRYHRLpJ",
    "xprv9s21ZrQH4r4TsiLvyLXqM9P7k1K3EYhA1kkD6xuquB5i39AU8KF42acDyL3qsDbU9NmZn6MsGSUYZEsuoePmjzsB3eFKSUEh3Gu1N3cqVUN",
    "xpub661MyMwAuDcm6CRQ5N4qiHKrJ39Xe1R1NyfouMKTTWcguwVcfrZJaNvhpebzGerh7gucBvzEQWRugZDuDXjNDRmXzSZe4c7mnTK97pTvGS8",
    "DMwo58pR1QLEFihHiXPVykYB6fJmsTeHvyTp7hRThAtCX8CvYzgPcn8XnmdfHGMQzT7ayAmfo4z3gY5KfbrZWZ6St24UVf2Qgo6oujFktLHdHY4",
    "DMwo58pR1QLEFihHiXPVykYB6fJmsTeHvyTp7hRThAtCX8CvYzgPcn8XnmdfHPmHJiEDXkTiJTVV9rHEBUem2mwVbbNfvT2MTcAqj3nesx8uBf9",
    "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzF93Y5wvzdUayhgkkFoicQZcP3y52uPPxFnfoLZB21Teqt1VvEHx",
    "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFAzHGBP2UuGCqWLTAPLcMtD5SDKr24z3aiUvKr9bJpdrcLg1y3G",
    "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Q5JXayek4PRsn35jii4veMimro1xefsM58PgBMrvdYre8QyULY",
    "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHL",
];

/// The calls of `ParseHDKeypath` in `parse_hd_keypath` (`core:src/test/bip32_tests.cpp:247-345`), and their answers.
const KEY_PATHS: [(&str, bool); 62] = [
    (
        "1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1",
        true,
    ),
    ("///////////////////////////", false),
    (
        "1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1'/1",
        true,
    ),
    ("//////////////////////////'/", false),
    (
        "1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/",
        true,
    ),
    ("1///////////////////////////", false),
    (
        "1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1'/",
        true,
    ),
    ("1/'//////////////////////////", false),
    ("", true),
    (" ", false),
    ("0", true),
    ("O", false),
    ("0000'/0000'/0000'", true),
    ("0000,/0000,/0000,", false),
    ("01234", true),
    ("0x1234", false),
    ("1", true),
    (" 1", false),
    ("42", true),
    ("m42", false),
    ("2147483647", true),
    ("2147483648", false),
    ("4294967295", false),
    ("4294967296", false),
    ("m", true),
    ("n", false),
    ("m/", true),
    ("n/", false),
    ("m/0", true),
    ("n/0", false),
    ("m/0'", true),
    ("m/0''", false),
    ("m/0h", true),
    ("m/0hh", false),
    ("m/0x", false),
    ("m/0a", false),
    ("m/0G", false),
    ("m/h0", false),
    ("m/0h/1h/2h", true),
    ("m/0'/0'", true),
    ("m/0h/0h", true),
    ("m/0'/0h", true),
    ("m/'0/0'", false),
    ("m/h0/0'", false),
    ("m/0/0", true),
    ("n/0/0", false),
    ("m/0/0/00", true),
    ("m/0/0/f00", false),
    (
        "m/0/0/000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        true,
    ),
    (
        "m/1/1/111111111111111111111111111111111111111111111111111111111111111111111111111111111111",
        false,
    ),
    ("m/0/00/0", true),
    ("m/0'/00/'0", false),
    ("m/1/", true),
    ("m/1//", false),
    ("m/2147483647", true),
    ("m/2147483648", false),
    ("m/4294967295", false),
    ("m/4294967296", false),
    ("m/0/2147483647", true),
    ("m/0/2147483648", false),
    ("m/0/4294967295", false),
    ("m/0/4294967296", false),
];

fn run_test(test: &TestVector) {
    let mut key = ExtKey::from_seed(&hex(test.seed)).unwrap();
    let mut public = key.neuter();
    for (expected_public, expected_private, child) in test.derivations {
        assert_eq!(
            ExtKey::decode(key.encode().expose().try_into().unwrap()).unwrap(),
            key
        );
        assert_eq!(
            rbw_keys::ExtPubKey::decode(&public.encode().unwrap()).unwrap(),
            public
        );
        assert_eq!(encode_ext_key(&key, &MAIN).expose(), *expected_private);
        assert_eq!(decode_ext_key(expected_private, &MAIN).unwrap(), key);
        assert_eq!(
            encode_ext_pub_key(&public, &MAIN).unwrap().expose(),
            *expected_public
        );
        assert_eq!(decode_ext_pub_key(expected_public, &MAIN).unwrap(), public);

        let next = key.derive(*child).unwrap();
        let next_public = next.neuter();
        assert_eq!(next.fingerprint, key.id_key_fingerprint());
        assert_eq!(next.fingerprint, public.id_key_fingerprint());
        if child & HARDENED_FLAG == 0 {
            assert_eq!(public.derive(*child).unwrap(), next_public);
        } else {
            assert!(public.derive(*child).is_none());
        }
        key = next;
        public = next_public;
    }
}

#[test]
fn bip32_test1() {
    run_test(&TEST_1);
}

#[test]
fn bip32_test2() {
    run_test(&TEST_2);
}

#[test]
fn bip32_test3() {
    run_test(&TEST_3);
}

#[test]
fn bip32_test4() {
    run_test(&TEST_4);
}

#[test]
fn bip32_test5() {
    for (i, text) in TEST_5.iter().enumerate() {
        assert!(decode_ext_key(text, &MAIN).is_none(), "{i}");
        assert!(decode_ext_pub_key(text, &MAIN).is_none(), "{i}");
    }
}

#[test]
fn bip32_derive_ext_key() {
    let master = decode_ext_key(TEST_1.derivations[0].1, &MAIN).unwrap();
    let path = [TEST_1.derivations[0].2, TEST_1.derivations[1].2];
    let (derived, origin) = derive_ext_key(&master, &path).unwrap();
    assert_eq!(
        encode_ext_key(&derived, &MAIN).expose(),
        TEST_1.derivations[2].1
    );
    assert_eq!(
        origin,
        KeyOriginInfo {
            fingerprint: master.id_key_fingerprint(),
            path: path.to_vec(),
        }
    );

    let (root, origin) = derive_ext_key(&master, &[]).unwrap();
    assert_eq!(root, master);
    assert_eq!(
        origin,
        KeyOriginInfo {
            fingerprint: master.id_key_fingerprint(),
            path: Vec::new(),
        }
    );

    let mut deepest = master;
    for _ in 0..255 {
        deepest = deepest.derive(0).unwrap();
    }
    assert!(derive_ext_key(&deepest, &[0]).is_none());
}

#[test]
fn bip32_has_hardened_derivation() {
    assert!(!has_hardened_derivation(&[]));
    assert!(!has_hardened_derivation(&[0, 1, 2]));
    assert!(has_hardened_derivation(&[HARDENED_FLAG]));
    assert!(has_hardened_derivation(&[0, HARDENED_FLAG | 1, 2]));
}

#[test]
fn bip32_max_depth() {
    let mut key = decode_ext_key(TEST_1.derivations[0].1, &MAIN).unwrap();
    let mut public = decode_ext_pub_key(TEST_1.derivations[0].0, &MAIN).unwrap();
    for _ in 0..255 {
        key = key.derive(0).unwrap();
        public = public.derive(0).unwrap();
    }
    assert_eq!((key.depth, public.depth), (255, 255));
    assert!(key.derive(0).is_none());
    assert!(public.derive(0).is_none());
}

#[test]
fn parse_hd_keypath_cases() {
    for (path, valid) in KEY_PATHS {
        assert_eq!(parse_hd_keypath(path).is_some(), valid, "{path:?}");
    }
    assert_eq!(
        parse_hd_keypath("m/0h/1h/2h").unwrap(),
        [HARDENED_FLAG, HARDENED_FLAG | 1, HARDENED_FLAG | 2]
    );
}

// The rest is ours.

#[test]
fn extended_keys_of_the_other_chains() {
    let key = decode_ext_key(TEST_1.derivations[0].1, &MAIN).unwrap();
    for params in [&TESTNET, &TESTNET4, &SIGNET, &REGTEST] {
        let private = encode_ext_key(&key, params);
        let public = encode_ext_pub_key(&key.neuter(), params).unwrap();
        // The test chains have one pair of prefixes, and mainnet another (`core:src/kernel/chainparams.cpp`).
        assert!(private.expose().starts_with("tprv"));
        assert!(public.expose().starts_with("tpub"));
        assert_eq!(decode_ext_key(private.expose(), params).unwrap(), key);
        assert_eq!(
            decode_ext_pub_key(public.expose(), params).unwrap(),
            key.neuter()
        );
        assert!(decode_ext_key(private.expose(), &MAIN).is_none());
        assert!(decode_ext_pub_key(public.expose(), &MAIN).is_none());
        assert!(decode_ext_pub_key(private.expose(), params).is_none());
        assert!(decode_ext_key(public.expose(), params).is_none());
    }
}

#[test]
fn derivation_with_the_tweak() {
    // `CExtPubKey::Derive` with `bip32_tweak_out` (`core:src/pubkey.cpp:415-421`): the private child is the private parent
    // plus the tweak.
    let key = decode_ext_key(TEST_2.derivations[0].1, &MAIN).unwrap();
    let (child, tweak) = key.neuter().derive_with_tweak(5).unwrap();
    let tweak_key = rbw_keys::Key::from_slice(&tweak, true).unwrap();
    assert_eq!(child, key.derive(5).unwrap().neuter());
    assert_ne!(tweak_key.pub_key(), child.pub_key);
    let mut sum = [0u8; 33];
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let digit = u16::from(tweak[i]) + u16::from(key.key.expose_secret()[i]) + carry;
        sum[i + 1] = u8::try_from(digit & 0xff).unwrap();
        carry = digit >> 8;
    }
    sum[0] = u8::try_from(carry).unwrap();
    // Modulo the group order, if the sum reaches it.
    let order = hex("00fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
    if sum.as_slice() >= order.as_slice() {
        let mut borrow = 0i16;
        for i in (0..33).rev() {
            let mut digit = i16::from(sum[i]) - i16::from(order[i]) - borrow;
            borrow = i16::from(digit < 0);
            if digit < 0 {
                digit += 256;
            }
            sum[i] = u8::try_from(digit).unwrap();
        }
    }
    assert_eq!(
        &sum[1..],
        key.derive(5).unwrap().key.expose_secret().as_slice()
    );
}

#[test]
fn uncompressed_keys_do_not_derive() {
    // Where Core asserts (`core:src/key.cpp:296`, `core:src/pubkey.cpp:344`).
    let mut key = decode_ext_key(TEST_1.derivations[0].1, &MAIN).unwrap();
    key.key = rbw_keys::Key::from_slice(key.key.expose_secret(), false).unwrap();
    assert!(key.derive(0).is_none());
    assert!(key.derive(HARDENED_FLAG).is_none());
    let public = key.neuter();
    assert!(public.derive(0).is_none());
    assert!(public.encode().is_none());
    assert!(encode_ext_pub_key(&public, &MAIN).is_none());
}
