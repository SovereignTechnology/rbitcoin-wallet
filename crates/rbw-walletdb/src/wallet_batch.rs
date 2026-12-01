//! Writing and reading single records: `WalletBatch` (`core:src/wallet/walletdb.cpp:66-316`, `:1252-1300`).
//!
//! Where Core writes more than one record outside a transaction, this is one transaction (WF-176). Core's listeners that
//! run when a transaction ends (`DbTxnListener`) are not here: a caller acts on what [`WalletBatch::txn_commit`] answers.

use rbw_keys::SecretBytes;
use rbw_keys::bip32::ExtPubKey;
use rbw_keys::key::Key;
use rbw_keys::pubkey::PubKey;
use rbw_keys::transaction::{OutPoint, Transaction, Txid};

use crate::codec::{DecodeError, key_of, string};
use crate::error::DatabaseError;
use crate::flags::WalletFlags;
use crate::records::{
    DescriptorId, DescriptorKey, ExtKeyValue, Locator, MasterKey, OutputType, Purpose, Record,
    RecordType, WalletDescriptor, variant_prefix,
};
use crate::sqlite::{Batch, BatchError, Database, ScanError};
use crate::wallet_tx::WalletTx;

/// Why a record was not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadError {
    /// The file.
    Batch(BatchError),
    /// The record.
    Decode(DecodeError),
}

impl From<BatchError> for ReadError {
    fn from(error: BatchError) -> Self {
        Self::Batch(error)
    }
}

impl From<DecodeError> for ReadError {
    fn from(error: DecodeError) -> Self {
        Self::Decode(error)
    }
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Batch(error) => error.fmt(f),
            Self::Decode(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for ReadError {}

/// `WalletBatch`.
#[derive(Debug)]
pub struct WalletBatch<'a> {
    batch: Batch<'a>,
}

impl<'a> WalletBatch<'a> {
    /// A batch on this database.
    pub fn new(database: &'a Database) -> Result<Self, DatabaseError> {
        Ok(Self {
            batch: database.batch()?,
        })
    }

    /// The records as bytes.
    pub fn raw(&mut self) -> &mut Batch<'a> {
        &mut self.batch
    }

    pub(crate) fn batch(&self) -> &Batch<'a> {
        &self.batch
    }

    /// `TxnBegin`.
    pub fn txn_begin(&mut self) -> Result<(), BatchError> {
        self.batch.txn_begin()
    }

    /// `TxnCommit`.
    pub fn txn_commit(&mut self) -> Result<(), BatchError> {
        self.batch.txn_commit()
    }

    /// `TxnAbort`.
    pub fn txn_abort(&mut self) -> Result<(), BatchError> {
        self.batch.txn_abort()
    }

    /// `HasActiveTxn`.
    pub fn has_active_txn(&self) -> bool {
        self.batch.has_active_txn()
    }

    /// Runs `f` in a transaction: the one there is, or one of its own.
    pub fn atomically<T, E: From<BatchError>>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, E>,
    ) -> Result<T, E> {
        if self.has_active_txn() {
            return f(self);
        }
        self.txn_begin()?;
        match f(self) {
            Ok(value) => {
                self.txn_commit()?;
                Ok(value)
            }
            Err(error) => {
                // When this fails the transaction is still open, and the end of the batch deals with it.
                let _ = self.txn_abort();
                Err(error)
            }
        }
    }

    /// Writes a record. Without `overwrite` one that is there is an error.
    pub fn write(&mut self, record: &Record, overwrite: bool) -> Result<(), BatchError> {
        let value = record.value().ok_or(BatchError::NoEncoding)?;
        self.batch.write(&record.key(), value.expose(), overwrite)
    }

    /// Writes a record, whether it is there or not.
    pub fn put(&mut self, record: &Record) -> Result<(), BatchError> {
        self.write(record, true)
    }

    /// `WriteName`.
    pub fn write_name(&mut self, address: &str, label: &[u8]) -> Result<(), BatchError> {
        self.put(&Record::Name {
            address: secret(address.as_bytes()),
            label: secret(label),
        })
    }

    /// `EraseName`.
    pub fn erase_name(&mut self, address: &str) -> Result<(), BatchError> {
        self.erase_at(RecordType::Name, &string(address.as_bytes()))
    }

    /// `WritePurpose`. Core's takes any text; its callers give one of these.
    pub fn write_purpose(&mut self, address: &str, purpose: Purpose) -> Result<(), BatchError> {
        self.put(&Record::Purpose {
            address: secret(address.as_bytes()),
            purpose: secret(purpose.text().as_bytes()),
        })
    }

    /// `ErasePurpose`.
    pub fn erase_purpose(&mut self, address: &str) -> Result<(), BatchError> {
        self.erase_at(RecordType::Purpose, &string(address.as_bytes()))
    }

    /// `WriteAddressPreviouslySpent`.
    pub fn write_address_previously_spent(
        &mut self,
        address: &str,
        previously_spent: bool,
    ) -> Result<(), BatchError> {
        if previously_spent {
            self.put(&dest_data(address, b"used", b"1"))
        } else {
            self.batch.erase(&dest_data(address, b"used", b"").key())
        }
    }

    /// `WriteAddressReceiveRequest`. `request` is what [`crate::records::ReceiveRequest::encode`] gives.
    pub fn write_address_receive_request(
        &mut self,
        address: &str,
        id: &str,
        request: &[u8],
    ) -> Result<(), BatchError> {
        self.put(&dest_data(address, format!("rr{id}").as_bytes(), request))
    }

    /// `EraseAddressReceiveRequest`.
    pub fn erase_address_receive_request(
        &mut self,
        address: &str,
        id: &str,
    ) -> Result<(), BatchError> {
        let record = dest_data(address, format!("rr{id}").as_bytes(), b"");
        self.batch.erase(&record.key())
    }

    /// `EraseAddressData`: every `destdata` record of the address.
    pub fn erase_address_data(&mut self, address: &str) -> Result<(), BatchError> {
        let prefix = key_of(RecordType::DestData.name(), &[&string(address.as_bytes())]);
        self.batch.erase_prefix(&prefix)
    }

    /// `WriteFullTx`: every witness variant, and then the transaction.
    pub fn write_full_tx(&mut self, tx: &WalletTx) -> Result<(), BatchError> {
        self.atomically(|batch| {
            for variant in tx.variants().values() {
                batch.write_wtx_variant(variant)?;
            }
            batch.write_tx_metadata(tx)
        })
    }

    /// `WriteWtxVariant`.
    pub fn write_wtx_variant(&mut self, tx: &Transaction) -> Result<(), BatchError> {
        self.put(&Record::WtxVariant(tx.clone()))
    }

    /// `WriteTxMetadata`: the `tx` record alone.
    pub fn write_tx_metadata(&mut self, tx: &WalletTx) -> Result<(), BatchError> {
        let key = key_of(RecordType::Tx.name(), &[&tx.txid().0]);
        self.batch.write(&key, &tx.encode(), true)
    }

    /// `EraseTx`: the transaction and all its variants.
    pub fn erase_tx(&mut self, txid: &Txid) -> Result<(), BatchError> {
        self.atomically(|batch| {
            batch.erase_at(RecordType::Tx, &txid.0)?;
            batch.batch.erase_prefix(&variant_prefix(txid))
        })
    }

    /// `WriteMasterKey`.
    pub fn write_master_key(&mut self, id: u32, key: &MasterKey) -> Result<(), BatchError> {
        self.put(&Record::MasterKey {
            id,
            value: key.clone(),
        })
    }

    /// `EraseMasterKey`.
    pub fn erase_master_key(&mut self, id: u32) -> Result<(), BatchError> {
        self.erase_at(RecordType::MasterKey, &id.to_le_bytes())
    }

    /// `WriteBestBlock`: an empty `bestblock`, and the locator in `bestblock_nomerkle`.
    pub fn write_best_block(&mut self, locator: &Locator) -> Result<(), BatchError> {
        self.atomically(|batch| {
            batch.put(&Record::BestBlock(Locator::default()))?;
            batch.put(&Record::BestBlockNoMerkle(locator.clone()))
        })
    }

    /// `ReadBestBlock`: the old record when it is not empty, else the new one.
    pub fn read_best_block(&self) -> Result<Option<Locator>, ReadError> {
        // A record Core cannot read is one it does not see. Here it is an error.
        if let Some(value) = self.read_at(RecordType::BestBlock)? {
            let locator = Locator::decode(value.expose())?;
            if !locator.0.is_empty() {
                return Ok(Some(locator));
            }
        }
        match self.read_at(RecordType::BestBlockNoMerkle)? {
            None => Ok(None),
            Some(value) => Ok(Some(Locator::decode(value.expose())?)),
        }
    }

    /// `IsEncrypted`: whether there is a master key record.
    pub fn is_encrypted(&self) -> Result<bool, BatchError> {
        let mut found = false;
        let walk = self
            .batch
            .for_each_in_prefix_range(&RecordType::MasterKey.prefix(), |_, _| {
                found = true;
                Err(())
            });
        match walk {
            Ok(()) | Err(ScanError::Stopped(())) => Ok(found),
            Err(ScanError::Step(error)) => Err(error),
            Err(ScanError::Cursor(_)) => Err(BatchError::NotOpen),
        }
    }

    /// `WriteOrderPosNext`.
    pub fn write_order_pos_next(&mut self, next: i64) -> Result<(), BatchError> {
        self.put(&Record::OrderPosNext(next))
    }

    /// `WriteActiveScriptPubKeyMan`.
    pub fn write_active_spk(
        &mut self,
        output_type: OutputType,
        id: DescriptorId,
        internal: bool,
    ) -> Result<(), BatchError> {
        self.put(&Record::ActiveSpk {
            internal,
            output_type,
            id,
        })
    }

    /// `EraseActiveScriptPubKeyMan`.
    pub fn erase_active_spk(
        &mut self,
        output_type: OutputType,
        internal: bool,
    ) -> Result<(), BatchError> {
        let record_type = if internal {
            RecordType::ActiveInternalSpk
        } else {
            RecordType::ActiveExternalSpk
        };
        self.erase_at(record_type, &[output_type.byte()])
    }

    /// `WriteDescriptorKey`: an error when the record is there. The key is written with the public key it has.
    pub fn write_descriptor_key(&mut self, id: DescriptorId, key: &Key) -> Result<(), BatchError> {
        let pub_key = key.pub_key();
        let value = DescriptorKey::new(&pub_key, key);
        self.write(&Record::DescriptorKey { id, pub_key, value }, false)
    }

    /// `WriteCryptedDescriptorKey`: the encrypted key, an error when it is there, and then the plain one goes.
    pub fn write_crypted_descriptor_key(
        &mut self,
        id: DescriptorId,
        pub_key: PubKey,
        secret: &[u8],
    ) -> Result<(), BatchError> {
        let plain = key_of(
            RecordType::WalletDescriptorKey.name(),
            &[&id.0, &string(pub_key.as_bytes())],
        );
        let record = Record::DescriptorCryptedKey {
            id,
            pub_key,
            secret: SecretBytes::new(secret.to_vec()),
        };
        self.atomically(|batch| {
            batch.write(&record, false)?;
            // Core does not look at this result. An encrypted wallet with the plain key still in it is not one.
            batch.batch.erase(&plain)
        })
    }

    /// `WriteDescriptor`.
    pub fn write_descriptor(
        &mut self,
        id: DescriptorId,
        value: &WalletDescriptor,
    ) -> Result<(), BatchError> {
        self.put(&Record::WalletDescriptor {
            id,
            value: value.clone(),
        })
    }

    /// `WriteDescriptorParentCache`, and with an index `WriteDescriptorDerivedCache`.
    pub fn write_descriptor_cache(
        &mut self,
        id: DescriptorId,
        key_index: u32,
        derivation_index: Option<u32>,
        xpub: &ExtPubKey,
    ) -> Result<(), BatchError> {
        self.put(&Record::DescriptorCache {
            id,
            key_index,
            derivation_index,
            xpub: ExtKeyValue(xpub.clone()),
        })
    }

    /// `WriteDescriptorLastHardenedCache`.
    pub fn write_descriptor_last_hardened_cache(
        &mut self,
        id: DescriptorId,
        key_index: u32,
        xpub: &ExtPubKey,
    ) -> Result<(), BatchError> {
        self.put(&Record::DescriptorLastHardened {
            id,
            key_index,
            xpub: ExtKeyValue(xpub.clone()),
        })
    }

    /// `WriteLockedUTXO`.
    pub fn write_locked_utxo(&mut self, point: OutPoint) -> Result<(), BatchError> {
        self.put(&Record::LockedUtxo(point))
    }

    /// `EraseLockedUTXO`.
    pub fn erase_locked_utxo(&mut self, point: OutPoint) -> Result<(), BatchError> {
        self.batch.erase(&Record::LockedUtxo(point).key())
    }

    /// `WriteWalletFlags`.
    pub fn write_wallet_flags(&mut self, flags: WalletFlags) -> Result<(), BatchError> {
        self.put(&Record::Flags(flags))
    }

    /// `WriteVersion`.
    pub fn write_version(&mut self, version: i32) -> Result<(), BatchError> {
        self.put(&Record::Version(version))
    }

    fn erase_at(&mut self, record_type: RecordType, fields: &[u8]) -> Result<(), BatchError> {
        self.batch.erase(&key_of(record_type.name(), &[fields]))
    }

    /// The value of a record whose key is its type alone.
    pub(crate) fn read_at(
        &self,
        record_type: RecordType,
    ) -> Result<Option<SecretBytes>, BatchError> {
        self.batch.read(&record_type.prefix())
    }
}

fn secret(bytes: &[u8]) -> SecretBytes {
    SecretBytes::new(bytes.to_vec())
}

fn dest_data(address: &str, key: &[u8], value: &[u8]) -> Record {
    Record::DestData {
        address: secret(address.as_bytes()),
        key: secret(key),
        value: secret(value),
    }
}

#[cfg(test)]
mod tests;
