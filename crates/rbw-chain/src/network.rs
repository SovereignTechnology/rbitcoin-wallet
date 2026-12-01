//! Which network the node has to be of.

use rbw_chainlink::BlockHash;
use rbw_nodelink::Urgency;

use crate::error::ChainError;
use crate::query::Chain;

/// The network the node has to be of (`spec/04` CS-002). Two signets with different challenges have the
/// same genesis block and the same name, so this does not tell them apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Network {
    /// Its name as `getblockchaininfo` gives it: `main`, `test`, `testnet4`, `signet` or `regtest`
    /// (`rbitcoin:crates/rbitcoin-rpc/src/methods/mod.rs:1200-1209`).
    pub chain: String,
    /// Its genesis block.
    pub genesis: BlockHash,
}

/// Core's networks and their genesis blocks (`core:src/kernel/chainparams.cpp:160`, `:285`, `:400`, `:540`, `:633`).
/// A signet's genesis block is the same whatever its challenge.
const NETWORKS: [(&str, &str); 5] = [
    (
        "main",
        "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
    ),
    (
        "test",
        "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943",
    ),
    (
        "testnet4",
        "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043",
    ),
    (
        "signet",
        "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6",
    ),
    (
        "regtest",
        "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206",
    ),
];

impl Network {
    /// The network of Core's name for a chain.
    pub fn by_chain_name(name: &str) -> Option<Self> {
        let (chain, genesis) = NETWORKS.iter().find(|(chain, _)| *chain == name)?;
        Some(Self {
            chain: (*chain).to_owned(),
            genesis: BlockHash::from_hex(genesis)?,
        })
    }

    /// Whether the node's genesis block is this network's.
    pub fn has_genesis(&self, chain: &Chain, urgency: Urgency) -> Result<bool, ChainError> {
        Ok(chain.hash_at(0, urgency)? == Some(self.genesis))
    }

    /// Whether the node is of this network: its genesis block and its name for its chain.
    pub fn is_of(&self, chain: &Chain, urgency: Urgency) -> Result<bool, ChainError> {
        Ok(self.has_genesis(chain, urgency)? && chain.info(urgency)?.chain == self.chain)
    }
}

#[cfg(test)]
mod tests {
    use super::{NETWORKS, Network};

    #[test]
    fn every_chain_has_its_genesis_block() {
        for (name, genesis) in NETWORKS {
            let network = Network::by_chain_name(name).unwrap();
            assert_eq!(network.chain, name);
            assert_eq!(network.genesis.to_hex(), genesis);
        }
        assert_eq!(Network::by_chain_name("testnet5"), None);
    }
}
