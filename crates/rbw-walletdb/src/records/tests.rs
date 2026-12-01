use rbw_coreutil::{hex_str, try_parse_hex};

use super::*;
use crate::testing::{Random, descriptor, key, master_key, probes, records, secret, xpub};

fn bytes(record: &Record) -> (Vec<u8>, Vec<u8>) {
    let value = record.value().expect("encodes");
    (record.key(), value.expose().to_vec())
}

#[test]
fn names() {
    for record_type in RecordType::ALL {
        let name = record_type.name();
        assert_eq!(RecordType::from_name(name.as_bytes()), Some(*record_type));
        let mut key = record_type.prefix();
        assert_eq!(usize::from(key[0]), name.len());
        assert_eq!(&key[1..], name.as_bytes());
        key.extend_from_slice(b"rest");
        assert_eq!(RecordType::of_key(&key), Some((*record_type, &b"rest"[..])));
        assert_eq!(
            record_type.is_legacy(),
            RecordType::LEGACY.contains(record_type)
        );
    }
    // `core:src/wallet/walletdb.cpp:32-64`: 32 names, 10 of them legacy.
    assert_eq!(RecordType::ALL.len(), 32);
    assert_eq!(RecordType::LEGACY.len(), 10);
    for key in [&b""[..], b"\x04ke", b"\x05keys!", b"key", b"\xff"] {
        assert_eq!(RecordType::of_key(key), None);
        assert_eq!(Record::decode(key, b""), Ok(Decoded::Unknown));
    }
}

/// Every type as bytes, written out by hand from `spec/05` section 4.
#[test]
fn the_bytes_of_each_type() {
    let id = DescriptorId([0x11; 32]);
    let i = &[0x11; 32][..];
    let private = key(1);
    let public = private.pub_key();
    let xpub_bytes = xpub(1).encode().expect("encodes");
    let mut random = Random::new(1);
    let tx = crate::testing::transaction(&mut random, true);
    let cases: Vec<(Record, Vec<u8>, Vec<u8>)> = vec![
        (
            Record::WalletDescriptor {
                id,
                value: descriptor("pkh(x)#12345678"),
            },
            [b"\x10walletdescriptor", i].concat(),
            [
                &b"\x0fpkh(x)#12345678"[..],
                &1_700_000_000_u64.to_le_bytes(),
                &3_i32.to_le_bytes(),
                &0_i32.to_le_bytes(),
                &1000_i32.to_le_bytes(),
            ]
            .concat(),
        ),
        (
            Record::DescriptorCache {
                id,
                key_index: 0x0102_0304,
                derivation_index: None,
                xpub: ExtKeyValue(xpub(1)),
            },
            [b"\x15walletdescriptorcache", i, b"\x04\x03\x02\x01"].concat(),
            [b"\x4a", &xpub_bytes[..]].concat(),
        ),
        (
            Record::DescriptorCache {
                id,
                key_index: 1,
                derivation_index: Some(2),
                xpub: ExtKeyValue(xpub(1)),
            },
            [
                b"\x15walletdescriptorcache",
                i,
                b"\x01\x00\x00\x00\x02\x00\x00\x00",
            ]
            .concat(),
            [b"\x4a", &xpub_bytes[..]].concat(),
        ),
        (
            Record::DescriptorLastHardened {
                id,
                key_index: 1,
                xpub: ExtKeyValue(xpub(1)),
            },
            [b"\x17walletdescriptorlhcache", i, b"\x01\x00\x00\x00"].concat(),
            [b"\x4a", &xpub_bytes[..]].concat(),
        ),
        (
            Record::DescriptorKey {
                id,
                pub_key: public,
                value: DescriptorKey::new(&public, &private),
            },
            [b"\x13walletdescriptorkey", i, b"\x21", public.as_bytes()].concat(),
            [
                // A vector of 214 bytes, and the hash of the two.
                &b"\xd6"[..],
                private.to_der().expose(),
                &rbw_keys::hash::hash256(&[public.as_bytes(), private.to_der().expose()].concat()),
            ]
            .concat(),
        ),
        (
            Record::DescriptorCryptedKey {
                id,
                pub_key: public,
                secret: secret(&[0xcc; 48]),
            },
            [b"\x14walletdescriptorckey", i, b"\x21", public.as_bytes()].concat(),
            [&b"\x30"[..], &[0xcc; 48]].concat(),
        ),
        (
            Record::ActiveSpk {
                internal: false,
                output_type: OutputType::Bech32,
                id,
            },
            b"\x11activeexternalspk\x02".to_vec(),
            i.to_vec(),
        ),
        (
            Record::ActiveSpk {
                internal: true,
                output_type: OutputType::Bech32m,
                id,
            },
            b"\x11activeinternalspk\x03".to_vec(),
            i.to_vec(),
        ),
        (
            Record::MasterKey {
                id: 1,
                value: master_key(),
            },
            b"\x04mkey\x01\x00\x00\x00".to_vec(),
            [
                &b"\x30"[..],
                &[0xc7; 48],
                b"\x08",
                &[0x5a; 8],
                &0_u32.to_le_bytes(),
                &25_000_u32.to_le_bytes(),
                b"\x00",
            ]
            .concat(),
        ),
        (
            Record::WtxVariant(tx.clone()),
            [&b"\x0awtxvariant"[..], &tx.txid().0, &tx.wtxid().0].concat(),
            tx.to_bytes(),
        ),
        (
            Record::Name {
                address: secret(b"addr"),
                label: secret(b"label"),
            },
            b"\x04name\x04addr".to_vec(),
            b"\x05label".to_vec(),
        ),
        (
            Record::Purpose {
                address: secret(b"addr"),
                purpose: secret(Purpose::Send.text().as_bytes()),
            },
            b"\x07purpose\x04addr".to_vec(),
            b"\x04send".to_vec(),
        ),
        (
            Record::DestData {
                address: secret(b"addr"),
                key: secret(b"used"),
                value: secret(b"1"),
            },
            b"\x08destdata\x04addr\x04used".to_vec(),
            b"\x011".to_vec(),
        ),
        (
            Record::LockedUtxo(OutPoint {
                txid: Txid([0x22; 32]),
                index: 5,
            }),
            [&b"\x0alockedutxo"[..], &[0x22; 32], b"\x05\x00\x00\x00"].concat(),
            b"1".to_vec(),
        ),
        (
            Record::OrderPosNext(-2),
            b"\x0corderposnext".to_vec(),
            b"\xfe\xff\xff\xff\xff\xff\xff\xff".to_vec(),
        ),
        (
            Record::Flags(
                WalletFlags::new(WalletFlags::DESCRIPTORS | WalletFlags::LAST_HARDENED_XPUB_CACHED)
                    .expect("known"),
            ),
            b"\x05flags".to_vec(),
            b"\x04\x00\x00\x00\x04\x00\x00\x00".to_vec(),
        ),
        (
            Record::Version(320_100),
            b"\x07version".to_vec(),
            b"\x64\xe2\x04\x00".to_vec(),
        ),
        (
            Record::BestBlock(Locator::default()),
            b"\x09bestblock".to_vec(),
            b"\x80\x11\x01\x00\x00".to_vec(),
        ),
        (
            Record::BestBlockNoMerkle(Locator(vec![BlockHash([3; 32]), BlockHash([4; 32])])),
            b"\x12bestblock_nomerkle".to_vec(),
            [&b"\x80\x11\x01\x00\x02"[..], &[3; 32], &[4; 32]].concat(),
        ),
    ];
    for (record, key, value) in cases {
        let name = record.record_type().name();
        assert_eq!(
            bytes(&record),
            (key.clone(), value.clone()),
            "{name}: {} {}",
            hex_str(&key),
            hex_str(&value)
        );
        assert_eq!(
            Record::decode(&key, &value),
            Ok(Decoded::Record(record)),
            "{name}"
        );
    }
}

/// The sizes of the records in the files the probes made with Core 32.1, and the few whose bytes were kept.
#[test]
fn the_sizes_are_those_of_cores_files() {
    let probes = probes();
    let samples = records(&mut Random::new(7));
    let mut seen = 0;
    for file in ["file_w_hot", "file_w_enc", "file_w_reuse", "file_w_blank"] {
        let file = probes.find_value(file);
        let types = file.find_value("record_types");
        for name in types.keys() {
            let record_type = RecordType::from_name(name).expect("a type we know");
            assert!(!record_type.is_legacy() && !record_type.is_inert());
            let measured = types.find_value(name);
            let lens = |what: &str| -> Vec<usize> {
                measured
                    .find_value(what)
                    .values()
                    .iter()
                    .map(|v| v.get_int::<i64>().expect("number"))
                    .map(|v| usize::try_from(v).expect("size"))
                    .collect()
            };
            use RecordType as T;
            let fixed_key = !matches!(record_type, T::Name | T::Purpose | T::DestData);
            let fixed_value = !matches!(
                record_type,
                T::Name
                    | T::Tx
                    | T::WtxVariant
                    | T::WalletDescriptor
                    | T::BestBlockNoMerkle
                    | T::DestData
            );
            let ours: Vec<_> = samples
                .iter()
                .filter(|r| r.record_type() == record_type)
                // Core's files hold only parents' keys in the cache.
                .filter(|r| {
                    !matches!(
                        r,
                        Record::DescriptorCache {
                            derivation_index: Some(_),
                            ..
                        }
                    )
                })
                .map(bytes)
                .collect();
            assert!(!ours.is_empty(), "{}", record_type.name());
            for (key, value) in ours {
                let rest = key.len() - record_type.prefix().len();
                if fixed_key {
                    assert_eq!(lens("key_rest_len"), [rest], "{}", record_type.name());
                }
                if fixed_value {
                    assert_eq!(lens("value_len"), [value.len()], "{}", record_type.name());
                }
                seen += 1;
            }
        }
        let small = file.find_value("small");
        let flags: i64 = small.find_value("flags").get_int().expect("flags");
        let flags = u64::try_from(flags).expect("flags");
        assert!(
            WalletFlags::load(flags)
                .expect("known")
                .has(WalletFlags::DESCRIPTORS)
        );
        let locator = small.find_value("bestblock_nomerkle");
        assert_eq!(locator.find_value("first_i32").get_int::<i64>(), Ok(70016));
    }
    assert!(seen > 30);
    let purposes = probes
        .find_value("file_w_hot")
        .find_value("small")
        .find_value("purpose_samples")
        .values();
    for sample in purposes {
        let hex = sample
            .find_value("value_hex_or_len")
            .get_str()
            .expect("hex");
        let value = try_parse_hex(hex).expect("hex");
        assert_eq!(
            decode_string(&value),
            Ok(secret(Purpose::Receive.text().as_bytes()))
        );
    }
    assert!(!purposes.is_empty());
}

#[test]
fn every_type_round_trips() {
    let mut random = Random::new(2);
    for _ in 0..200 {
        for record in records(&mut random) {
            let (key, value) = bytes(&record);
            assert_eq!(
                Record::decode(&key, &value),
                Ok(Decoded::Record(record.clone())),
                "{}",
                record.record_type().name()
            );
        }
    }
}

/// WF-040: every byte counts. No shorter and no longer key or value is a record.
#[test]
fn records_are_read_to_their_ends() {
    for record in records(&mut Random::new(3)) {
        let name = record.record_type().name();
        let (key, value) = bytes(&record);
        let head = record.record_type().prefix().len();
        for len in head..key.len() {
            let short = Record::decode(&key[..len], &value);
            // A derived key without its index is a parent's.
            let parent = matches!(
                record,
                Record::DescriptorCache {
                    derivation_index: Some(_),
                    ..
                }
            ) && len + 4 == key.len();
            assert_eq!(short.is_ok(), parent, "{name} key of {len}");
        }
        for len in 0..value.len() {
            let short = Record::decode(&key, &value[..len]);
            let unread = matches!(record, Record::LockedUtxo(_));
            assert_eq!(short.is_ok(), unread, "{name} value of {len}");
        }
        let longer = |bytes: &[u8], more: usize| [bytes, &vec![0; more]].concat();
        let parent = matches!(
            record,
            Record::DescriptorCache {
                derivation_index: None,
                ..
            }
        );
        for more in 1..=5 {
            assert_eq!(
                Record::decode(&longer(&key, more), &value).is_ok(),
                parent && more == 4,
                "{name} key"
            );
        }
        if !matches!(record, Record::LockedUtxo(_)) {
            assert_eq!(
                Record::decode(&key, &longer(&value, 1)),
                Err(DecodeError::Trailing),
                "{name}"
            );
        }
    }
}

/// Nothing in a file makes the codecs panic, and what they take they give back.
#[test]
fn damaged_records() {
    let mut random = Random::new(4);
    let samples: Vec<_> = records(&mut random).iter().map(bytes).collect();
    let mut taken = 0;
    for _ in 0..20_000 {
        let at = usize::try_from(random.below(samples.len().try_into().unwrap())).unwrap();
        let (mut key, mut value) = samples[at].clone();
        for _ in 0..=random.below(3) {
            let bytes = if random.below(3) == 0 {
                &mut key
            } else {
                &mut value
            };
            let len = u64::try_from(bytes.len()).unwrap();
            let at = usize::try_from(random.below(len)).unwrap();
            match random.below(4) {
                0 => bytes.truncate(at),
                1 => {
                    let more = random.below(9);
                    bytes.extend(random.bytes(more));
                }
                2 if at < bytes.len() => bytes[at] = random.array::<1>()[0],
                _ if at < bytes.len() => bytes[at] ^= 1 << random.below(8),
                _ => {}
            }
        }
        if let Ok(Decoded::Record(record)) = Record::decode(&key, &value) {
            use RecordType as T;
            let (again_key, again_value) = bytes(&record);
            assert_eq!(again_key, key);
            // These are read as Core reads them, which is not only what Core writes.
            let as_core = matches!(
                record.record_type(),
                T::LockedUtxo | T::Tx | T::BestBlock | T::BestBlockNoMerkle
            );
            if !as_core {
                assert_eq!(again_value, value);
            }
            taken += 1;
        }
    }
    assert!(taken > 1000, "{taken}");
    for _ in 0..20_000 {
        let mut key = RecordType::ALL[usize::try_from(random.below(32)).unwrap()].prefix();
        let more = random.below(80);
        key.extend(random.bytes(more));
        let len = random.below(200);
        let _ = Record::decode(&key, &random.bytes(len));
    }
}

/// Types that are not read are named and left alone (WF-050).
#[test]
fn types_that_are_not_read() {
    for record_type in RecordType::ALL {
        let unread = record_type.is_legacy() || record_type.is_inert();
        let decoded = Record::decode(&record_type.prefix(), b"");
        assert_eq!(
            decoded == Ok(Decoded::NotRead(*record_type)),
            unread,
            "{}",
            record_type.name()
        );
    }
}

#[test]
fn rules_within_a_record() {
    let rule = |record: &Record, change: &dyn Fn(&mut Vec<u8>, &mut Vec<u8>)| {
        let (mut key, mut value) = bytes(record);
        change(&mut key, &mut value);
        match Record::decode(&key, &value) {
            Err(DecodeError::Rule(text)) => text,
            other => panic!("{other:?}"),
        }
    };
    let id = DescriptorId([1; 32]);
    let (one, two) = (key(1), key(2));
    let (pub_one, pub_two) = (one.pub_key(), two.pub_key());
    let plain = Record::DescriptorKey {
        id,
        pub_key: pub_one,
        value: DescriptorKey::new(&pub_one, &one),
    };
    assert_eq!(
        rule(&plain, &|_, v| *v.last_mut().unwrap() ^= 1),
        "Error reading wallet database: descriptor unencrypted key CPubKey/CPrivKey corrupt"
    );
    // The hash fits, and the key is another's.
    let swapped = Record::DescriptorKey {
        id,
        pub_key: pub_one,
        value: DescriptorKey::new(&pub_one, &two),
    };
    assert_eq!(
        rule(&swapped, &|_, _| {}),
        "Error reading wallet database: descriptor unencrypted key does not belong to its public key"
    );
    let der = secret(b"not a key");
    let broken = Record::DescriptorKey {
        id,
        pub_key: pub_two,
        value: DescriptorKey {
            hash: key_pair_hash(&pub_two, der.expose()),
            der,
        },
    };
    assert_eq!(
        rule(&broken, &|_, _| {}),
        "Error reading wallet database: descriptor unencrypted key CPrivKey corrupt"
    );
    // The first byte of the public key says its length.
    assert_eq!(
        rule(&plain, &|k, _| k[20 + 32 + 1] = 5),
        "A public key is not one"
    );
    let cache = Record::DescriptorLastHardened {
        id,
        key_index: 0,
        xpub: ExtKeyValue(xpub(1)),
    };
    let text = "A descriptor cache record does not hold an extended public key";
    assert_eq!(rule(&cache, &|_, v| v[1 + 41] = 4), text, "not compressed");
    assert_eq!(rule(&cache, &|_, v| v[43..].fill(0xff)), text, "no point");
    assert_eq!(
        rule(&cache, &|_, v| {
            v[0] = 73;
            v.pop();
        }),
        text
    );
    let active = Record::ActiveSpk {
        internal: false,
        output_type: OutputType::Legacy,
        id,
    };
    assert_eq!(
        rule(&active, &|k, _| *k.last_mut().unwrap() = 4),
        UNKNOWN_OUTPUT_TYPE
    );
    let mut random = Random::new(5);
    let samples = records(&mut random);
    let of = |t: RecordType| samples.iter().find(|r| r.record_type() == t).unwrap();
    assert_eq!(rule(of(RecordType::Tx), &|k, _| k[5] ^= 1), TX_KEY);
    assert_eq!(
        rule(of(RecordType::WtxVariant), &|k, _| k[15] ^= 1),
        VARIANT_TXID
    );
    assert_eq!(
        rule(of(RecordType::WtxVariant), &|k, _| k[50] ^= 1),
        VARIANT_WTXID
    );
    assert_eq!(rule(of(RecordType::Flags), &|_, v| v[7] = 1), UNKNOWN_FLAGS);
}

/// Every extended key the cache can hold is one `decode` takes, and one that has no encoding is not written.
#[test]
fn an_extended_key_without_an_encoding() {
    let mut key = xpub(1);
    key.pub_key = PubKey::from_slice(key.pub_key.decompress().expect("point").as_bytes());
    let record = Record::DescriptorLastHardened {
        id: DescriptorId([0; 32]),
        key_index: 0,
        xpub: ExtKeyValue(key),
    };
    assert!(record.value().is_none());
}

#[test]
fn ranges() {
    let value = descriptor("x");
    assert_eq!(value.clone().with_range(true), value);
    let single = value.with_range(false);
    assert_eq!(
        (single.range_start, single.range_end, single.next_index),
        (0, 1, 3)
    );
}

#[test]
fn identifiers() {
    // SHA-256 of "abc" (FIPS 180-2), which is not reversed in the file and is in the log.
    let id = DescriptorId::of_compat_string(b"abc");
    assert_eq!(
        hex_str(&id.0),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        id.to_string(),
        "ad1500f261ff10b49c7a1796a36103b02322ae5dde404141eacf018fbf1678ba"
    );
}

#[test]
fn output_types() {
    for (byte, text) in [
        (0, "legacy"),
        (1, "p2sh-segwit"),
        (2, "bech32"),
        (3, "bech32m"),
    ] {
        let output_type = OutputType::from_byte(byte).expect("known");
        assert_eq!((output_type.byte(), output_type.text()), (byte, text));
    }
    for byte in 4..=255 {
        assert_eq!(OutputType::from_byte(byte), None);
    }
}

#[test]
fn purposes() {
    for purpose in [Purpose::Receive, Purpose::Send, Purpose::Refund] {
        assert_eq!(Purpose::from_text(purpose.text().as_bytes()), Some(purpose));
    }
    assert_eq!(Purpose::from_text(b"unknown"), None);
    assert_eq!(Purpose::from_text(b""), None);
}

/// `LocatorEntries`: eleven steps of one, then the steps double, and the genesis block is the last.
#[test]
fn locator_heights() {
    assert_eq!(Locator::heights(0), [0]);
    assert_eq!(Locator::heights(3), [3, 2, 1, 0]);
    assert_eq!(
        Locator::heights(100),
        [
            100, 99, 98, 97, 96, 95, 94, 93, 92, 91, 90, 89, 87, 83, 75, 59, 27, 0
        ]
    );
    // The probe's `bestblock_nomerkle` had 18 hashes.
    let of_18 = (0..1000).filter(|tip| Locator::heights(*tip).len() == 18);
    assert!(of_18.eq(74..=137));
    for tip in 0..2000 {
        let heights = Locator::heights(tip);
        assert_eq!((heights[0], *heights.last().unwrap()), (tip, 0));
        assert!(heights.windows(2).all(|w| w[0] > w[1]));
    }
    assert!(Locator::heights(u32::MAX).len() < 64);
}

/// Any version of a locator is read, as in Core, and more hashes than there are bytes for are not.
#[test]
fn locators() {
    let bytes = [&b"\x01\x00\x00\x00\x01"[..], &[9; 32]].concat();
    assert_eq!(
        Locator::decode(&bytes),
        Ok(Locator(vec![BlockHash([9; 32])]))
    );
    for bad in [
        &b""[..],
        b"\x80\x11\x01",
        b"\x80\x11\x01\x00",
        b"\x80\x11\x01\x00\x01",
        b"\x80\x11\x01\x00\xfe\xff\xff\xff\x01",
        b"\x80\x11\x01\x00\xff\xff\xff\xff\xff\xff\xff\xff\xff",
        b"\x80\x11\x01\x00\x00\x00",
    ] {
        assert!(Locator::decode(bad).is_err(), "{}", hex_str(bad));
    }
}

/// The fields in the order of `spec/05` section 4.10.
#[test]
fn receive_requests() {
    let request = ReceiveRequest {
        version: 1,
        id: 2,
        date: 3,
        recipient_version: 4,
        address: b"a".to_vec(),
        label: b"bc".to_vec(),
        amount: 5,
        message: b"d".to_vec(),
        payment_request: b"e".to_vec(),
        authenticated_merchant: b"f".to_vec(),
    };
    let bytes = [
        &b"\x01\x00\x00\x00"[..],
        b"\x02\x00\x00\x00\x00\x00\x00\x00",
        b"\x03\x00\x00\x00",
        b"\x04\x00\x00\x00",
        b"\x01a",
        b"\x02bc",
        b"\x05\x00\x00\x00\x00\x00\x00\x00",
        b"\x01d",
        b"\x01e",
        b"\x01f",
    ]
    .concat();
    assert_eq!(request.encode(), bytes);
    assert_eq!(ReceiveRequest::decode(&bytes), Ok(request));
    for len in 0..bytes.len() {
        assert!(ReceiveRequest::decode(&bytes[..len]).is_err());
    }
    let longer = [&bytes[..], b"\x00"].concat();
    assert_eq!(ReceiveRequest::decode(&longer), Err(DecodeError::Trailing));
}

/// `Debug` of every record shows nothing a user would call private.
#[test]
fn debug_is_redacted() {
    let id = DescriptorId([0xab; 32]);
    for record in records(&mut Random::new(6)) {
        let shown = format!("{record:?}");
        for text in ["nothing", "nobody", "receive"] {
            assert!(!shown.contains(text), "{shown}");
        }
    }
    assert!(!format!("{id:?}").contains("171"));
    let der = DescriptorKey::new(&key(1).pub_key(), &key(1));
    assert!(format!("{der:?}").contains("redacted"));
}
