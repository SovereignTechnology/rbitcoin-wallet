//! The part of a load that needs descriptors: what `rbw_walletdb::load` asks of the engine.

use std::cell::RefCell;
use std::collections::BTreeMap;

use rbw_keys::AddressParams;
use rbw_walletdb::load::{DescriptorCheck, DescriptorError, LoadedDescriptor};
use rbw_walletdb::records::DescriptorId;

use crate::descriptor_spkm::DescriptorScriptPubKeyMan;
use crate::wallet_descriptor::parse_one;

/// How many positions the descriptors of a file may name together when another program wrote it last (WF-184): ten times what
/// Core imports as one range (`core:src/rpc/util.cpp:1338-1340`).
pub const FOREIGN_POSITIONS: u64 = 10_000_000;

/// Parses the descriptors of a wallet file and makes its managers, as `LoadDescriptorWalletRecords` and
/// `LoadDescriptorScriptPubKeyMan` do (`core:src/wallet/walletdb.cpp:759-915`, `core:src/wallet/wallet.cpp:3625-3634`).
///
/// The managers are made while the file is read, as in Core, and are there for the wallet afterwards. Nothing was told to a
/// [`crate::WalletStorage`]: the wallet adds each manager's scripts to what it watches, and its creation time.
pub struct LoadCheck {
    params: &'static AddressParams,
    keypool_size: i64,
    managers: RefCell<BTreeMap<DescriptorId, DescriptorScriptPubKeyMan>>,
    /// How many positions there may be.
    most_positions: Option<u64>,
}

impl std::fmt::Debug for LoadCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LoadCheck(<redacted>)")
    }
}

impl LoadCheck {
    /// For this chain, with `-keypool`.
    pub fn new(params: &'static AddressParams, keypool_size: i64) -> Self {
        Self {
            params,
            keypool_size,
            managers: RefCell::new(BTreeMap::new()),
            most_positions: None,
        }
    }

    /// Refuses a file whose descriptors name more positions than this together. The scripts of each one are derived and kept, and
    /// a file of a few hundred bytes can name billions.
    #[must_use]
    pub fn with_at_most(mut self, positions: u64) -> Self {
        self.most_positions = Some(positions);
        self
    }

    /// The managers of the load that was done with this.
    pub fn into_managers(self) -> BTreeMap<DescriptorId, DescriptorScriptPubKeyMan> {
        self.managers.into_inner()
    }
}

impl DescriptorCheck for LoadCheck {
    fn parse(&self, descriptor: &[u8]) -> Result<bool, DescriptorError> {
        Ok(parse_one(descriptor, self.params)?.is_range())
    }

    fn load(&self, id: &DescriptorId, descriptor: &LoadedDescriptor) -> Result<(), String> {
        let manager =
            DescriptorScriptPubKeyMan::from_loaded(*id, descriptor, self.keypool_size, self.params)
                .map_err(|error| error.message().to_owned())?;
        self.managers.borrow_mut().insert(*id, manager);
        Ok(())
    }

    fn most_positions(&self) -> Option<u64> {
        self.most_positions
    }
}
