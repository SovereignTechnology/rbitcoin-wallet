//! The option table: every option `bitcoind` 32.1 registers, with Core's registration and our disposition
//! (`spec/07-launcher.md` section 3, LA-040, LA-045).
//!
//! The rows are `options_gen.rs`, written by `conformance/tools/gen_options.py` from what Core registers
//! (`conformance/data/core-32.1/options.json`), the release binary's own help text and the hand-kept
//! `spec/07-options-overlay.toml`. This module gives them their types, registers them into an
//! [`ArgsManager`] and looks them up.

use rbw_args::{ArgsManager, OptionsCategory, RegisterError};

use crate::node_options;
use crate::options_gen::{INPUTS, OPTIONS};

/// Who gives an option its meaning (`spec/07-launcher.md` section 3, column "Owner").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    /// `rbw-launcher` itself.
    Launcher,
    /// `rbw-edge`, the RPC front.
    Edge,
    /// The rbitcoin node.
    Node,
    /// `rbw-walletd`, the wallet process.
    Walletd,
    /// The GUI only; `bitcoind` registers these hidden and ignores them (`core:src/init.cpp:498`).
    Gui,
    /// The launcher and the wallet process.
    LauncherWalletd,
    /// The launcher and the edge.
    LauncherEdge,
    /// The node and the wallet process.
    NodeWalletd,
}

impl Owner {
    /// The owner as `spec/07-options-overlay.toml` writes it.
    pub fn as_str(self) -> &'static str {
        match self {
            Owner::Launcher => "launcher",
            Owner::Edge => "edge",
            Owner::Node => "node",
            Owner::Walletd => "walletd",
            Owner::Gui => "gui",
            Owner::LauncherWalletd => "launcher+walletd",
            Owner::LauncherEdge => "launcher+edge",
            Owner::NodeWalletd => "node+walletd",
        }
    }
}

/// What happens to an option (`spec/07-launcher.md` section 3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disposition {
    /// Translated to a node conf key.
    Mapped,
    /// Core's behaviour is produced by the owner process.
    Emulated,
    /// A value other than Core's default stops the start (LA-041).
    Refused,
    /// Accepted; a value other than Core's default is logged once as a warning (decision D9).
    AcceptedNoEffect,
}

/// Core's default for an option, with the type Core reads the option as (`GetBoolArg`, `GetIntArg`,
/// `GetArg`; `spec/07-launcher.md` section 3 and Appendix A). LA-041 turns on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoreDefault {
    /// Core has no value by default: any value counts as set.
    Unset,
    /// The default depends on the chain, the machine or the build, or is an amount the overlay gives no default
    /// for: any explicit value counts as other than the default.
    Varies,
    /// An amount in satoshis, read with `ParseMoney` (`core:src/util/moneystr.cpp:45-87`): a value that parses to
    /// it is the default, however it is written (`0.000001`, `0.00000100`).
    Amount(i64),
    /// Read with `GetBoolArg`.
    Bool(bool),
    /// Read with `GetIntArg`.
    Int(i64),
    /// Read with `GetArg`.
    Str(&'static str),
}

/// How a mapped option's value becomes the node's conf value (the overlay's `conversion`; LA-043 for the
/// ones that are functions).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Conversion {
    /// The boolean as `0` or `1`.
    Bool,
    /// The inverted boolean.
    NotBool,
    /// The integer Core reads, in decimal.
    Int,
    /// Each value as given, one conf line per value.
    Str,
    /// The node's name of the selected chain, under `network`.
    Chain,
    /// The function of the module `mappings` that has the mapping's id: Core's own check of the value
    /// (LA-043), the row's refusal rule, then the node's conf lines. It is called at every start, whether
    /// the option is set or not.
    Function,
}

/// The mapping of a mapped option (`spec/07-launcher.md` section 3, column "Mapping and notes").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mapping {
    /// The mapping's id in `spec/07-options-overlay.toml`.
    pub id: &'static str,
    /// The conversion.
    pub conversion: Conversion,
    /// The rbitcoin-node conf key; empty where a [`Conversion::Function`] row names none. A function can
    /// write other keys beside it.
    pub node_key: &'static str,
}

/// One option of `bitcoind` 32.1: what Core registers (`AddArg`, `core:src/common/args.cpp:657`) and what
/// we do with it (`spec/07-launcher.md` section 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OptionRow {
    /// The option with its dash: `-datadir`.
    pub name: &'static str,
    /// The string Core passes to `AddArg`: the name and the placeholder its help shows, `-datadir=<dir>`.
    pub registration: &'static str,
    /// Core's flags, as the `ArgsManager` constants.
    pub flags: u32,
    /// Core's category, which is the group of the help text.
    pub category: OptionsCategory,
    /// Whether Core registers it with `AddHiddenArgs`.
    pub hidden: bool,
    /// The help paragraph, as the release binary prints it once it is wrapped; empty for a hidden option.
    pub help: &'static str,
    /// Where Core registers it: `src/init.cpp:522`.
    pub core: &'static str,
    /// Who gives it its meaning.
    pub owner: Owner,
    /// What happens to it.
    pub disposition: Disposition,
    /// The requirement of `spec/07-launcher.md` that governs the row.
    pub requirement: &'static str,
    /// Core's default.
    pub default: CoreDefault,
    /// The mapping, for a [`Disposition::Mapped`] row.
    pub mapping: Option<Mapping>,
    /// For a refused row, the text after `is not supported with rbitcoin-node: ` (LA-041).
    pub reason: &'static str,
    /// For a mapped row whose table cell says "warned": the text logged beside the mapping.
    pub warning: &'static str,
    /// An accepted-no-effect row that gets no warning (the GUI-only options).
    pub silent: bool,
    /// For an accepted-no-effect row whose Core default is not what the node does: the value the node
    /// acts as whatever is asked (`-txindex`: the node always has the index, `spec/07-launcher.md`
    /// section 3.2). That value gets no warning; the other one, given explicitly, does.
    pub node_does: Option<bool>,
    /// For an accepted-no-effect row with no node key of its own, the boolean option whose value the node
    /// acts on instead (`-fixedseeds` follows `-dnsseed`, which is `no_seeds`; `spec/07-launcher.md`
    /// section 3.3). A value equal to that option's gets no warning.
    pub node_follows: Option<&'static str>,
}

impl OptionRow {
    /// Whether Core flags the option `SENSITIVE`: its value is never printed, logged or put into an error
    /// text (LA-027).
    pub fn is_sensitive(&self) -> bool {
        self.flags & ArgsManager::SENSITIVE != 0
    }
}

/// Every option `bitcoind` 32.1 registers in the Linux release build, in the order Core registers them
/// (`SetupServerArgs`, `core:src/init.cpp:477`; LA-040).
pub fn option_table() -> &'static [OptionRow] {
    &OPTIONS
}

/// The files the table was generated from, each with the sha256 it had then, by path from the repository
/// root. A test hashes them again, so a stale table fails `cargo test` (LA-045).
pub fn option_table_inputs() -> &'static [(&'static str, &'static str)] {
    INPUTS
}

/// The row of an option given with its dash, as `GetArgFlags` is asked (`core:src/common/args.cpp:268`).
pub fn find_option(name: &str) -> Option<&'static OptionRow> {
    OPTIONS.iter().find(|row| row.name == name)
}

/// Whether `name`, an option name without its dash as a settings key has it, is a `SENSITIVE` option.
pub fn is_sensitive_name(name: &[u8]) -> bool {
    let of_core = OPTIONS
        .iter()
        .any(|row| row.is_sensitive() && row.name.as_bytes().get(1..) == Some(name));
    let is_this = |one: &rbw_node_keys::NodeKey| one.setting().as_bytes() == name;
    of_core
        || rbw_node_keys::KEYS
            .iter()
            .any(|one| one.is_private() && is_this(one))
}

/// Registers the whole table, as `SetupServerArgs` does for `bitcoind` (`core:src/init.cpp:477`; LA-040).
/// The error is one Core would assert on, and a test proves the table has none.
pub fn register_options(args: &mut ArgsManager) -> Result<(), RegisterError> {
    for row in &OPTIONS {
        args.add_arg(row.registration, row.help, row.flags, row.category)?;
    }
    Ok(())
}

/// The launcher's own options, which `bitcoind` does not have (`spec/07-launcher.md` section 2.4,
/// LA-028): each starts with `-rbw`, none is a Core option, none carries a secret. They are registered
/// hidden, so that the help stays Core's until it gets its `-rbw` group (LA-002).
///
/// * `-rbwnodebin=<path>`: the node binary; by default `rbitcoin-node` beside the launcher (LA-060).
/// * `-rbwnoderpcport=<port>`: also open the node's TCP RPC on `127.0.0.1:<port>` (LA-063).
/// * `-rbwedgebin=<path>`: the edge binary; by default `rbw-edge` beside the launcher (LA-209).
/// * `-rbwutilbin=<path>`: the `rbw-util` binary; by default `rbw-util` beside the launcher (LA-209).
/// * `-rbwchainbin=<path>`: the `rbw-chain` binary; by default `rbw-chain` beside the launcher (LA-209).
/// * `-rbwwalletdbin=<path>`: the `rbw-walletd` binary; by default `rbw-walletd` beside the launcher (LA-209).
/// * `-rbwallownetfs`: wallets on network and FUSE filesystems are opened (`spec/05-wallet-file-format.md` WF-174).
/// * `-rbwforcejournal=<wallet>`: this wallet is opened although its journal is somebody else's (WF-171).
/// * `-rbwmaxfeerate=<amt>`: ceiling for the feerates the node reports (`spec/03b-transactions-coins-fees.md` WT-507); default 0.01 BTC/kvB.
/// * `-rbwallowfs`: the wallet process is not confined to its folders (`spec/06-security.md` §7). The files of
///   backupwallet, restorewallet and exportwatchonlywallet do not need it: the launcher opens them for the process
///   (SE-053). A development escape hatch; do not use it in production.
/// * `-rbwcontrolfd=0`: the standard input is the control channel of the graphical interface that has started the
///   launcher (section 10.2, the module `gui`). On the command line alone, and no other value.
pub const LAUNCHER_OPTIONS: [&str; 11] = [
    "-rbwnodebin",
    "-rbwnoderpcport",
    "-rbwedgebin",
    "-rbwutilbin",
    "-rbwchainbin",
    "-rbwwalletdbin",
    "-rbwallownetfs",
    "-rbwforcejournal",
    "-rbwmaxfeerate",
    "-rbwallowfs",
    "-rbwcontrolfd",
];

/// Registers [`LAUNCHER_OPTIONS`] and the options `-rbwnode-<key>`, after [`register_options`].
pub fn register_launcher_options(args: &mut ArgsManager) -> Result<(), RegisterError> {
    args.add_hidden_args(&LAUNCHER_OPTIONS)?;
    node_options::register(args)
}
