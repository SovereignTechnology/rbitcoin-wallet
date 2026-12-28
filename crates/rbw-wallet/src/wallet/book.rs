//! The address book and the locked coins (`core:src/wallet/wallet.cpp`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use rbw_keys::transaction::OutPoint;
use rbw_keys::{Destination, SecretBytes};
use rbw_walletdb::records::Purpose;
use rbw_walletdb::wallet_batch::WalletBatch;

use super::{State, Storage};
use crate::error::WalletError;

/// `CAddressBookData` (`core:src/wallet/wallet.h:238-278`). `Debug` shows nothing of it.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct AddressBookData {
    /// The label: none for an address that is change.
    pub label: Option<Vec<u8>>,
    /// What it was recorded for.
    pub purpose: Option<Purpose>,
    /// `previously_spent`: a coin of it was spent while the wallet avoided reuse.
    pub previously_spent: bool,
    /// The receive requests, by their number.
    pub receive_requests: BTreeMap<Vec<u8>, Vec<u8>>,
}

impl fmt::Debug for AddressBookData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AddressBookData(<redacted>)")
    }
}

impl AddressBookData {
    /// `IsChange`.
    pub fn is_change(&self) -> bool {
        self.label.is_none()
    }

    /// `GetLabel`.
    pub fn label(&self) -> &[u8] {
        self.label.as_deref().unwrap_or_default()
    }
}

impl State {
    /// `FindAddressBookEntry` (`core:src/wallet/wallet.cpp:3352-3360`).
    pub fn find_address_book_entry(
        &self,
        destination: &Destination,
        allow_change: bool,
    ) -> Option<&AddressBookData> {
        self.address_book
            .get(destination)
            .filter(|entry| allow_change || !entry.is_change())
    }

    /// `SetAddressBookWithDB` (`core:src/wallet/wallet.cpp:2519-2553`). The notification is the GUI's.
    pub fn set_address_book_with_db(
        &mut self,
        st: &Storage,
        batch: &mut WalletBatch<'_>,
        destination: &Destination,
        label: &[u8],
        purpose: Option<Purpose>,
    ) -> bool {
        let record = self.address_book.entry(destination.clone()).or_default();
        record.label = Some(label.to_vec());
        if purpose.is_some() {
            record.purpose = purpose;
        }
        let encoded = st.encode(destination);
        if let Some(purpose) = purpose
            && batch.write_purpose(&encoded, purpose).is_err()
        {
            st.wallet_log("Error: fail to write address book 'purpose' entry");
            return false;
        }
        if batch.write_name(&encoded, label).is_err() {
            st.wallet_log("Error: fail to write address book 'name' entry");
            return false;
        }
        true
    }

    /// `SetAddressBook` (`core:src/wallet/wallet.cpp:2555-2559`).
    pub fn set_address_book(
        &mut self,
        st: &Storage,
        destination: &Destination,
        label: &[u8],
        purpose: Option<Purpose>,
    ) -> Result<bool, WalletError> {
        let mut batch = st.batch()?;
        Ok(self.set_address_book_with_db(st, &mut batch, destination, label, purpose))
    }

    /// `DelAddressBook` (`core:src/wallet/wallet.cpp:2561-2605`).
    pub fn del_address_book(
        &mut self,
        st: &Storage,
        destination: &Destination,
    ) -> Result<bool, WalletError> {
        let done = st.run_within_txn(|batch| {
            // Core's line has the name of the function, and where to report it.
            if st.is_mine_destination(destination) {
                st.wallet_log("DelAddressBookWithDB called with IsMine address, NOT SUPPORTED.");
                return Ok(false);
            }
            let encoded = st.encode(destination);
            let erased = [
                (batch.erase_address_data(&encoded), "data"),
                (batch.erase_purpose(&encoded), "purpose"),
                (batch.erase_name(&encoded), "name"),
            ];
            for (result, what) in erased {
                if result.is_err() {
                    st.wallet_log(format!("Error: cannot erase address book entry {what}"));
                    return Ok(false);
                }
            }
            Ok(true)
        })?;
        if done {
            self.address_book.remove(destination);
        }
        Ok(done)
    }

    /// `ListAddrBookAddresses` (`core:src/wallet/wallet.cpp:2690-2704`) of one label.
    pub fn list_addr_book_addresses(&self, label: &[u8]) -> Vec<Destination> {
        self.address_book
            .iter()
            .filter(|(_, entry)| !entry.is_change() && entry.label() == label)
            .map(|(destination, _)| destination.clone())
            .collect()
    }

    /// `ListAddrBookLabels` (`core:src/wallet/wallet.cpp:2706-2718`).
    pub fn list_addr_book_labels(&self, purpose: Option<Purpose>) -> BTreeSet<Vec<u8>> {
        self.address_book
            .values()
            .filter(|entry| !entry.is_change())
            .filter(|entry| purpose.is_none() || entry.purpose == purpose)
            .map(|entry| entry.label().to_vec())
            .collect()
    }

    /// `LoadLockedCoin`. A coin that is there stays as it is.
    pub fn load_locked_coin(&mut self, coin: OutPoint, persistent: bool) {
        self.locked_coins.entry(coin).or_insert(persistent);
    }

    /// `LockCoin` (`core:src/wallet/wallet.cpp:2776-2785`).
    pub fn lock_coin(
        &mut self,
        st: &Storage,
        coin: OutPoint,
        persist: bool,
    ) -> Result<bool, WalletError> {
        self.load_locked_coin(coin, persist);
        if persist {
            return Ok(st.batch()?.write_locked_utxo(coin).is_ok());
        }
        Ok(true)
    }

    /// `UnlockCoin` (`core:src/wallet/wallet.cpp:2787-2800`).
    pub fn unlock_coin(&mut self, st: &Storage, coin: &OutPoint) -> Result<bool, WalletError> {
        if self.locked_coins.remove(coin) == Some(true) {
            return Ok(st.batch()?.erase_locked_utxo(*coin).is_ok());
        }
        Ok(true)
    }

    /// `UnlockAllCoins` (`core:src/wallet/wallet.cpp:2802-2812`).
    pub fn unlock_all_coins(&mut self, st: &Storage) -> Result<bool, WalletError> {
        let mut batch = st.batch()?;
        let mut success = true;
        for (coin, persistent) in &self.locked_coins {
            if *persistent {
                success = success && batch.erase_locked_utxo(*coin).is_ok();
            }
        }
        self.locked_coins.clear();
        Ok(success)
    }

    /// `IsLockedCoin`.
    pub fn is_locked_coin(&self, coin: &OutPoint) -> bool {
        self.locked_coins.contains_key(coin)
    }

    /// `ListLockedCoins`.
    pub fn list_locked_coins(&self) -> Vec<OutPoint> {
        self.locked_coins.keys().copied().collect()
    }

    /// `SetAddressPreviouslySpent` (`core:src/wallet/wallet.cpp:2902-2914`).
    pub fn set_address_previously_spent(
        &mut self,
        st: &Storage,
        batch: &mut WalletBatch<'_>,
        destination: &Destination,
        used: bool,
    ) -> bool {
        if matches!(destination, Destination::None(_)) {
            return false;
        }
        if used {
            self.address_book
                .entry(destination.clone())
                .or_default()
                .previously_spent = true;
        } else if let Some(entry) = self.address_book.get_mut(destination) {
            entry.previously_spent = false;
        }
        batch
            .write_address_previously_spent(&st.encode(destination), used)
            .is_ok()
    }

    /// `IsAddressPreviouslySpent`.
    pub fn is_address_previously_spent(&self, destination: &Destination) -> bool {
        self.address_book
            .get(destination)
            .is_some_and(|entry| entry.previously_spent)
    }

    /// `GetAddressReceiveRequests` (`core:src/wallet/wallet.cpp:2932-2941`).
    pub fn address_receive_requests(&self) -> Vec<SecretBytes> {
        self.address_book
            .values()
            .flat_map(|entry| entry.receive_requests.values())
            .map(|request| SecretBytes::new(request.clone()))
            .collect()
    }

    /// How many bytes those have together, without the one with this address and id: a new one takes its place.
    pub fn address_receive_requests_len(&self, address: &Destination, id: &str) -> usize {
        let entries = self.address_book.values();
        let requests = entries.flat_map(|entry| entry.receive_requests.values());
        let entry = self.address_book.get(address);
        let old = entry.and_then(|entry| entry.receive_requests.get(id.as_bytes()));
        let all: usize = requests.map(Vec::len).sum();
        all.saturating_sub(old.map_or(0, Vec::len))
    }

    /// `SetAddressReceiveRequest` (`core:src/wallet/wallet.cpp:2943-2948`).
    pub fn set_address_receive_request(
        &mut self,
        st: &Storage,
        batch: &mut WalletBatch<'_>,
        destination: &Destination,
        id: &str,
        value: &[u8],
    ) -> bool {
        if batch
            .write_address_receive_request(&st.encode(destination), id, value)
            .is_err()
        {
            return false;
        }
        self.address_book
            .entry(destination.clone())
            .or_default()
            .receive_requests
            .insert(id.as_bytes().to_vec(), value.to_vec());
        true
    }

    /// `EraseAddressReceiveRequest` (`core:src/wallet/wallet.cpp:2950-2955`).
    pub fn erase_address_receive_request(
        &mut self,
        st: &Storage,
        batch: &mut WalletBatch<'_>,
        destination: &Destination,
        id: &str,
    ) -> bool {
        if batch
            .erase_address_receive_request(&st.encode(destination), id)
            .is_err()
        {
            return false;
        }
        self.address_book
            .entry(destination.clone())
            .or_default()
            .receive_requests
            .remove(id.as_bytes());
        true
    }
}
