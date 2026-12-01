use std::collections::BTreeMap;

use super::*;
use crate::testing::{
    Lines, Random, descriptor, key, master_key, records, secret, settings, transaction, wallet_tx,
    xpub,
};
use crate::wallet_tx::BlockHash;

fn database(lines: &Lines) -> Database {
    Database::in_memory(settings(lines)).expect("open")
}

fn all(batch: &WalletBatch<'_>) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut out = BTreeMap::new();
    batch
        .batch()
        .for_each(|k, v| {
            out.insert(k.to_vec(), v.to_vec());
            Ok::<_, ()>(())
        })
        .expect("cursor");
    out
}

/// What each function writes is the record of its type.
#[test]
fn what_is_written() {
    let db = database(&Lines::default());
    let mut batch = WalletBatch::new(&db).expect("batch");
    let mut random = Random::new(1);
    let id = DescriptorId([7; 32]);
    let locator = Locator(vec![BlockHash([1; 32])]);
    let tx = wallet_tx(&mut random);
    let plain = key(1);
    let pub_key = plain.pub_key();
    let point = OutPoint {
        txid: tx.txid(),
        index: 3,
    };
    let flags = WalletFlags::new(WalletFlags::DESCRIPTORS).expect("known");
    let address = || secret(b"addr");
    let mut expected: Vec<Record> = Vec::new();
    let check = |batch: &WalletBatch<'_>, expected: &[Record]| {
        let expected: BTreeMap<_, _> = expected
            .iter()
            .map(|r| (r.key(), r.value().expect("encodes").expose().to_vec()))
            .collect();
        assert_eq!(all(batch), expected);
    };

    batch.write_name("addr", b"label").expect("write");
    expected.push(Record::Name {
        address: address(),
        label: secret(b"label"),
    });
    check(&batch, &expected);
    batch.write_purpose("addr", Purpose::Refund).expect("write");
    expected.push(Record::Purpose {
        address: address(),
        purpose: secret(b"refund"),
    });
    check(&batch, &expected);
    batch
        .write_address_previously_spent("addr", true)
        .expect("write");
    expected.push(dest_data("addr", b"used", b"1"));
    check(&batch, &expected);
    batch
        .write_address_receive_request("addr", "12", b"request")
        .expect("write");
    expected.push(dest_data("addr", b"rr12", b"request"));
    check(&batch, &expected);
    batch.write_full_tx(&tx).expect("write");
    expected.push(Record::WtxVariant(tx.tx().clone()));
    expected.push(Record::Tx(Box::new(tx.clone())));
    check(&batch, &expected);
    batch.write_master_key(5, &master_key()).expect("write");
    expected.push(Record::MasterKey {
        id: 5,
        value: master_key(),
    });
    check(&batch, &expected);
    batch.write_best_block(&locator).expect("write");
    expected.push(Record::BestBlock(Locator::default()));
    expected.push(Record::BestBlockNoMerkle(locator));
    check(&batch, &expected);
    batch.write_order_pos_next(6).expect("write");
    expected.push(Record::OrderPosNext(6));
    check(&batch, &expected);
    for internal in [false, true] {
        batch
            .write_active_spk(OutputType::Bech32, id, internal)
            .expect("write");
        expected.push(Record::ActiveSpk {
            internal,
            output_type: OutputType::Bech32,
            id,
        });
        check(&batch, &expected);
    }
    batch.write_descriptor_key(id, &plain).expect("write");
    expected.push(Record::DescriptorKey {
        id,
        pub_key,
        value: DescriptorKey::new(&pub_key, &plain),
    });
    check(&batch, &expected);
    batch
        .write_descriptor(id, &descriptor("text"))
        .expect("write");
    expected.push(Record::WalletDescriptor {
        id,
        value: descriptor("text"),
    });
    check(&batch, &expected);
    for derivation_index in [None, Some(9)] {
        batch
            .write_descriptor_cache(id, 1, derivation_index, &xpub(1))
            .expect("write");
        expected.push(Record::DescriptorCache {
            id,
            key_index: 1,
            derivation_index,
            xpub: ExtKeyValue(xpub(1)),
        });
        check(&batch, &expected);
    }
    batch
        .write_descriptor_last_hardened_cache(id, 2, &xpub(2))
        .expect("write");
    expected.push(Record::DescriptorLastHardened {
        id,
        key_index: 2,
        xpub: ExtKeyValue(xpub(2)),
    });
    check(&batch, &expected);
    batch.write_locked_utxo(point).expect("write");
    expected.push(Record::LockedUtxo(point));
    check(&batch, &expected);
    batch.write_wallet_flags(flags).expect("write");
    expected.push(Record::Flags(flags));
    check(&batch, &expected);
    batch.write_version(320_100).expect("write");
    expected.push(Record::Version(320_100));
    check(&batch, &expected);

    // And each thing that is erased.
    let mut gone = |batch: &WalletBatch<'_>, record: Record| {
        expected.retain(|r| r.key() != record.key());
        check(batch, &expected);
    };
    batch.erase_name("addr").expect("erase");
    gone(
        &batch,
        Record::Name {
            address: address(),
            label: secret(b""),
        },
    );
    batch.erase_purpose("addr").expect("erase");
    gone(
        &batch,
        Record::Purpose {
            address: address(),
            purpose: secret(b""),
        },
    );
    batch
        .write_address_previously_spent("addr", false)
        .expect("erase");
    gone(&batch, dest_data("addr", b"used", b""));
    batch
        .erase_address_receive_request("addr", "12")
        .expect("erase");
    gone(&batch, dest_data("addr", b"rr12", b""));
    batch.erase_master_key(5).expect("erase");
    gone(
        &batch,
        Record::MasterKey {
            id: 5,
            value: master_key(),
        },
    );
    for internal in [false, true] {
        batch
            .erase_active_spk(OutputType::Bech32, internal)
            .expect("erase");
        gone(
            &batch,
            Record::ActiveSpk {
                internal,
                output_type: OutputType::Bech32,
                id,
            },
        );
    }
    batch.erase_locked_utxo(point).expect("erase");
    gone(&batch, Record::LockedUtxo(point));
}

/// A transaction that cannot be written whole is not written at all (WF-176).
#[test]
fn several_records_are_one_transaction() {
    let db = database(&Lines::default());
    let mut batch = WalletBatch::new(&db).expect("batch");
    let mut random = Random::new(2);
    let mut tx = wallet_tx(&mut random);
    let mut other = tx.tx().clone();
    other.inputs[0].witness = vec![vec![1]];
    tx.add_variant(other).expect("a variant");
    batch.write_full_tx(&tx).expect("write");
    let other = wallet_tx(&mut random);
    batch.write_full_tx(&other).expect("write");
    assert_eq!(all(&batch).len(), 5);
    batch.erase_tx(&tx.txid()).expect("erase");
    let left = all(&batch);
    assert_eq!(left.len(), 2);
    assert!(left.contains_key(&Record::Tx(Box::new(other)).key()));

    let before = all(&batch);
    let failed: Result<(), BatchError> = batch.atomically(|batch| {
        batch.write_version(1)?;
        batch.write_version(2)?;
        Err(BatchError::NoEncoding)
    });
    assert_eq!(failed, Err(BatchError::NoEncoding));
    assert!(!batch.has_active_txn());
    assert_eq!(all(&batch), before);

    // Inside a transaction of the caller's, the caller's end of it counts.
    batch.txn_begin().expect("begin");
    batch.write_best_block(&Locator::default()).expect("write");
    assert!(batch.has_active_txn());
    batch.txn_abort().expect("abort");
    assert_eq!(all(&batch), before);
}

/// A key is written once; its encrypted form replaces it.
#[test]
fn descriptor_keys() {
    let db = database(&Lines::default());
    let mut batch = WalletBatch::new(&db).expect("batch");
    let id = DescriptorId([7; 32]);
    let plain = key(1);
    batch.write_descriptor_key(id, &plain).expect("write");
    assert!(batch.write_descriptor_key(id, &plain).is_err());
    batch
        .write_crypted_descriptor_key(id, plain.pub_key(), &[1; 48])
        .expect("write");
    let left = all(&batch);
    let record = Record::DescriptorCryptedKey {
        id,
        pub_key: plain.pub_key(),
        secret: secret(&[1; 48]),
    };
    assert_eq!(left.into_keys().collect::<Vec<_>>(), [record.key()]);
    assert!(
        batch
            .write_crypted_descriptor_key(id, plain.pub_key(), &[2; 48])
            .is_err()
    );
    assert!(!batch.has_active_txn());
}

/// Only the one address's data, also where an address is the beginning of another.
#[test]
fn erase_address_data() {
    let db = database(&Lines::default());
    let mut batch = WalletBatch::new(&db).expect("batch");
    for address in ["addr", "addr2"] {
        batch
            .write_address_previously_spent(address, true)
            .expect("write");
        batch
            .write_address_receive_request(address, "1", b"x")
            .expect("write");
    }
    batch.erase_address_data("addr").expect("erase");
    let left = all(&batch);
    assert_eq!(left.len(), 2);
    assert!(left.contains_key(&dest_data("addr2", b"used", b"").key()));
    assert!(left.contains_key(&dest_data("addr2", b"rr1", b"").key()));
}

#[test]
fn reads() {
    let db = database(&Lines::default());
    let mut batch = WalletBatch::new(&db).expect("batch");
    assert_eq!(batch.read_best_block(), Ok(None));
    assert_eq!(batch.is_encrypted(), Ok(false));
    let locator = Locator(vec![BlockHash([1; 32])]);
    batch.write_best_block(&locator).expect("write");
    assert_eq!(batch.read_best_block(), Ok(Some(locator.clone())));
    let old = Locator(vec![BlockHash([2; 32])]);
    batch.put(&Record::BestBlock(old.clone())).expect("write");
    assert_eq!(batch.read_best_block(), Ok(Some(old)));
    let key = Record::BestBlock(Locator::default()).key();
    batch.raw().write(&key, b"\x01", true).expect("write");
    assert!(matches!(batch.read_best_block(), Err(ReadError::Decode(_))));
    batch.raw().erase(&key).expect("erase");
    assert_eq!(batch.read_best_block(), Ok(Some(locator)));

    // A record whose name only begins with `mkey` is not a master key.
    batch.raw().write(b"\x05mkeys", b"", true).expect("write");
    assert_eq!(batch.is_encrypted(), Ok(false));
    batch.write_master_key(1, &master_key()).expect("write");
    assert_eq!(batch.is_encrypted(), Ok(true));
    let tx = transaction(&mut Random::new(3), true);
    batch.write_wtx_variant(&tx).expect("write");
    db.close().expect("close");
    assert_eq!(batch.is_encrypted(), Err(BatchError::NotOpen));
    assert_eq!(
        batch.read_best_block(),
        Err(ReadError::Batch(BatchError::NotOpen))
    );
}

/// Every record comes back from a file as it went in.
#[test]
fn records_in_a_file() {
    let db = database(&Lines::default());
    let mut batch = WalletBatch::new(&db).expect("batch");
    let samples = records(&mut Random::new(4));
    for record in &samples {
        batch.put(record).expect("write");
    }
    let stored = all(&batch);
    assert_eq!(stored.len(), samples.len());
    for record in samples {
        let value = &stored[&record.key()];
        assert_eq!(
            Record::decode(&record.key(), value),
            Ok(crate::records::Decoded::Record(record))
        );
    }
}
