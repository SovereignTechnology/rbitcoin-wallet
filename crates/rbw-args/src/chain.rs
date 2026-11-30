//! Chain selection: a port of `core:src/util/chaintype.{h,cpp}`, of `ArgsManager::GetChainArg` and of the
//! base chain parameters (`core:src/chainparamsbase.{h,cpp}`).

use crate::args::ArgsManager;
use crate::error::ArgsError;
use crate::interpret::{interpret_bool, setting_name};
use crate::settings::get_setting;

/// `enum class ChainType` (`core:src/util/chaintype.h:12`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ChainType {
    /// `MAIN`
    Main,
    /// `TESTNET`: testnet3.
    Testnet,
    /// `SIGNET`
    Signet,
    /// `REGTEST`
    Regtest,
    /// `TESTNET4`
    Testnet4,
}

impl ChainType {
    /// The chain's name: `main`, `test`, `testnet4`, `signet` or `regtest`. It is the `-chain=` value, the
    /// configuration file section and the `chain` field of `getblockchaininfo`.
    ///
    /// Port of `ChainTypeToString` (`core:src/util/chaintype.cpp:12`).
    pub fn as_str(self) -> &'static str {
        match self {
            ChainType::Main => "main",
            ChainType::Testnet => "test",
            ChainType::Testnet4 => "testnet4",
            ChainType::Signet => "signet",
            ChainType::Regtest => "regtest",
        }
    }

    /// The chain a name stands for; `None` for anything but the five names, which are case sensitive.
    ///
    /// Port of `ChainTypeFromString` (`core:src/util/chaintype.cpp:29`).
    pub fn from_name(chain: &[u8]) -> Option<ChainType> {
        match chain {
            b"main" => Some(ChainType::Main),
            b"test" => Some(ChainType::Testnet),
            b"testnet4" => Some(ChainType::Testnet4),
            b"signet" => Some(ChainType::Signet),
            b"regtest" => Some(ChainType::Regtest),
            _ => None,
        }
    }
}

/// `CBaseChainParams` (`core:src/chainparamsbase.h:20`): what `bitcoind` and `bitcoin-cli` both need to know
/// of a chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BaseChainParams {
    data_dir: &'static str,
    rpc_port: u16,
}

impl BaseChainParams {
    /// `DataDir()`: the chain's directory under the data directory; empty for main.
    pub fn data_dir(&self) -> &'static str {
        self.data_dir
    }

    /// `RPCPort()`: the default RPC port.
    pub fn rpc_port(&self) -> u16 {
        self.rpc_port
    }
}

impl ChainType {
    /// The chain's base parameters: main has no directory and port 8332, testnet3 `testnet3` and 18332,
    /// testnet4 `testnet4` and 48332, signet `signet` and 38332, regtest `regtest` and 18443.
    ///
    /// Port of `CreateBaseChainParams` (`core:src/chainparamsbase.cpp:40`).
    pub fn base_params(self) -> BaseChainParams {
        let (data_dir, rpc_port) = match self {
            ChainType::Main => ("", 8332),
            ChainType::Testnet => ("testnet3", 18332),
            ChainType::Testnet4 => ("testnet4", 48332),
            ChainType::Signet => ("signet", 38332),
            ChainType::Regtest => ("regtest", 18443),
        };
        BaseChainParams { data_dir, rpc_port }
    }
}

/// `std::variant<ChainType, std::string>`, the result of `GetChainArg`.
enum ChainArg {
    Known(ChainType),
    Unknown(Vec<u8>),
}

impl ArgsManager {
    /// Selects the chain: its base parameters, which name the net data directory, and its configuration
    /// file section.
    ///
    /// Port of `SelectBaseParams` (`core:src/chainparamsbase.cpp:57`), whose global becomes a field. As in
    /// Core the path cache is not cleared.
    pub fn select_base_params(&mut self, chain: ChainType) {
        self.base_params = Some(chain.base_params());
        self.select_config_network(chain.as_str());
    }

    /// The selected chain's base parameters; `None` until [`ArgsManager::select_base_params`] is called.
    ///
    /// Core's `BaseParams()` (`core:src/chainparamsbase.cpp:30`), which asserts that a chain is selected.
    pub fn base_params(&self) -> Option<BaseChainParams> {
        self.base_params
    }

    /// The `-regtest`, `-signet`, `-testnet`, `-testnet4` or `-chain=` setting as a chain, or as the string
    /// given if `-chain` names none.
    ///
    /// Port of `GetChainArg` (`core:src/common/args.cpp:924`). The four switches are read with Core's
    /// chain rules ([`get_setting`] with `get_chain_type`): no section applies, a file's last value counts,
    /// and a negation is skipped, so `-noregtest` on the command line does not undo `regtest=1` in the
    /// file. `-chain` is read as any other option.
    fn get_chain_arg(&self) -> Result<ChainArg, ArgsError> {
        let get_net = |arg: &str| -> Result<bool, ArgsError> {
            let value = get_setting(&self.settings, b"", setting_name(arg), false, false, true);
            Ok(if value.is_null() {
                false
            } else if value.is_bool() {
                value.get_bool()?
            } else {
                interpret_bool(value.get_str_bytes()?)
            })
        };

        let regtest = get_net("-regtest")?;
        let signet = get_net("-signet")?;
        let testnet = get_net("-testnet")?;
        let testnet4 = get_net("-testnet4")?;
        let chain_arg = self.get_arg("-chain")?;

        let chosen = [chain_arg.is_some(), regtest, signet, testnet, testnet4];
        if chosen.iter().filter(|set| **set).count() > 1 {
            return Err(ArgsError::new(
                "Invalid combination of -regtest, -signet, -testnet, -testnet4 and -chain. Can use at most one.",
            ));
        }
        if let Some(chain_arg) = chain_arg {
            return Ok(match ChainType::from_name(&chain_arg) {
                Some(parsed) => ChainArg::Known(parsed),
                // Not a known string, so return original string
                None => ChainArg::Unknown(chain_arg),
            });
        }
        Ok(ChainArg::Known(if regtest {
            ChainType::Regtest
        } else if signet {
            ChainType::Signet
        } else if testnet {
            ChainType::Testnet
        } else if testnet4 {
            ChainType::Testnet4
        } else {
            ChainType::Main
        }))
    }

    /// The chain the arguments select; main by default.
    ///
    /// Port of `GetChainType` (`core:src/common/args.cpp:910`). Errors, as Core throws them: more than one
    /// of the five options (`Invalid combination of -regtest, -signet, -testnet, -testnet4 and -chain. Can
    /// use at most one.`) and a `-chain` value that is no chain (`Unknown chain %s.`).
    pub fn get_chain_type(&self) -> Result<ChainType, ArgsError> {
        match self.get_chain_arg()? {
            ChainArg::Known(chain) => Ok(chain),
            ChainArg::Unknown(name) => Err(ArgsError::cat(&[b"Unknown chain ", &name, b"."])),
        }
    }

    /// The name of the chain the arguments select, or the `-chain` value as given if it names none.
    ///
    /// Port of `GetChainTypeString` (`core:src/common/args.cpp:917`).
    pub fn get_chain_type_string(&self) -> Result<Vec<u8>, ArgsError> {
        Ok(match self.get_chain_arg()? {
            ChainArg::Known(chain) => chain.as_str().as_bytes().to_vec(),
            ChainArg::Unknown(name) => name,
        })
    }
}
