//! What differs between the product and the conformance build (`docs/m0-plan.md` decision D14;
//! `spec/07-launcher.md` section 8, LA-140).
//!
//! The launcher's logic is generic over [`Hooks`]. The product binary passes the zero-sized
//! [`ProductHooks`]; the conformance binary, a separate crate from step S14 on, passes its own, so that the
//! release binary holds none of its behaviour.

use std::time::{SystemTime, UNIX_EPOCH};

use rbw_args::{ArgsManager, ChainType};

use crate::disposition::Verdict;
use crate::options::OptionRow;

/// A wall-clock time: what Core's logger reads from `SystemClock::now()` (`core:src/logging.cpp:309`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Timestamp {
    /// Seconds since the Unix epoch.
    pub secs: i64,
    /// The microseconds within the second, 0 to 999,999.
    pub micros: u32,
}

/// The differences between the product build and the conformance build: the names and versions that are
/// printed, the clock, and, each with the product's answer as its default, what a conformance build does
/// differently with the node, the edge and the options (`conformance/conformance-mode.toml` has one row
/// per difference; `spec/07-launcher.md` LA-141).
pub trait Hooks {
    /// Core's `CLIENT_NAME` (`core:CMakeLists.txt:29`): ours in the product (`spec/07-launcher.md`
    /// decision D1), per test profile in the conformance build (`docs/m0-plan.md` decision D8).
    fn client_name(&self) -> &'static str;

    /// What Core's `FormatFullVersion()` gives (`core:src/clientversion.cpp:56`): `v` and the version, as
    /// in the first line of `-version` (LA-002, decision D2).
    fn version(&self) -> &'static str;

    /// The Bitcoin Core release whose `bitcoind` interface is implemented, as `-version` names it
    /// (decision D2).
    fn core_version(&self) -> &'static str;

    /// The time a log line is stamped with.
    fn now(&self) -> Timestamp;

    /// What this build does with `option` instead of the product's verdicts `product`, or `None` to keep
    /// them, which is all the product ever does (`spec/07-launcher.md` section 8, LA-140): the release
    /// binary holds no other answer. The conformance build answers for the rows of its table (LA-141),
    /// such as `-connect=0`, which the product refuses and Core's test framework writes into every
    /// `bitcoin.conf` (`core:test/functional/test_framework/util.py:556-557`). `args` have been through
    /// parameter interaction.
    fn conformance_verdicts(
        &self,
        option: &'static OptionRow,
        args: &ArgsManager,
        product: &[Verdict],
    ) -> Option<Vec<Verdict>> {
        let _ = (option, args, product);
        None
    }

    /// The file name of the edge's binary, looked for beside the launcher's own unless `-rbwedgebin`
    /// says where it is (LA-209): `rbw-edge`. Each build starts the edge of its own kind by name
    /// (decision D14).
    fn edge_binary_name(&self) -> &'static str {
        "rbw-edge"
    }

    /// Variables added to the node's environment, which is otherwise `PATH` alone (LA-062): none in
    /// the product. The allow-list of the supported node release is empty, and `RBITCOIN_*` variables
    /// change what the node does.
    fn node_environment(&self) -> &'static [(&'static str, &'static str)] {
        &[]
    }

    /// Lines added to the node's conf file after the launcher's own and the mapped options', as
    /// `(key, value)`: none in the product (LA-061). A key must be one of the node release's table,
    /// none that the launcher writes itself and neither of the node's notify keys (LA-071).
    fn node_conf_extra(&self) -> &'static [(&'static str, &'static str)] {
        &[]
    }

    /// Whether this build refuses to run on `chain`, with the text of the init error: the product
    /// refuses none (`spec/07-launcher.md` LA-143 is the conformance build's).
    fn refuse_chain(&self, chain: ChainType) -> Option<&'static str> {
        let _ = chain;
        None
    }

    /// Whether a wallet takes from the external signer a transaction that is not the one it sent: never in the product
    /// (`spec/06-security.md` SE-033). Core does, and the signer of its functional test returns another one.
    fn signer_any_transaction(&self) -> bool {
        false
    }

    /// A line that names the build at the start of `debug.log`: none in the product.
    fn banner(&self) -> Option<&'static str> {
        None
    }

    /// Whether the launcher copies each line of the node's own log into `debug.log` as the node writes it, followed
    /// by [`Self::node_log_needles`] (`conformance/conformance-mode.toml` CM-020): never in the product, whose
    /// `debug.log` holds none of the node's lines (decision D17), and which therefore does not read `node.log` at all.
    fn copies_node_log(&self) -> bool {
        false
    }

    /// The lines that follow `line`, one line of the node's log without its line feed, in `debug.log` when
    /// [`Self::copies_node_log`]: Core's words for what the node logged, which Core's tests look for. None in the
    /// product.
    fn node_log_needles(&self, line: &[u8]) -> Vec<Vec<u8>> {
        let _ = line;
        Vec::new()
    }

    /// Whether the launcher is a Core with its wallet built in. Without it there are no wallets, whatever the options
    /// say, as in Core's build without the wallet (`core:src/dummywallet.cpp:18-25`): a conformance profile whose
    /// `config.ini` has `ENABLE_WALLET=false` (`conformance/conformance-mode.toml` CM-025). Always so in the product.
    fn wallet_compiled(&self) -> bool {
        true
    }

    /// Whether wallets are opened on network and FUSE filesystems without `-rbwallownetfs`
    /// (`spec/05-wallet-file-format.md` WF-174): never in the product. In the conformance build, when the lab can give
    /// Core's tests no local filesystem (`conformance/conformance-mode.toml` CM-027).
    fn wallets_on_shared_fs(&self) -> bool {
        false
    }

    /// Whether wallet processes run without the Landlock path rules of `spec/06-security.md` §7, as with
    /// `-rbwallowfs`: never in the product, where that option is the operator's own. In the conformance build, when
    /// the file `rbw-conformance-allow-fs` is beside the binary: Core's tests name backup and restore files outside
    /// the wallet folder, which the product's path rules refuse until the launcher's fd handoff (SE-053) is built
    /// (`conformance/conformance-mode.toml` CM-029).
    fn wallets_unconfined(&self) -> bool {
        false
    }
}

/// The product's hooks: our own name and version, never Core's (`spec/07-launcher.md` decisions D1 and
/// D2), and the real clock.
#[derive(Clone, Copy, Debug, Default)]
pub struct ProductHooks;

impl Hooks for ProductHooks {
    fn client_name(&self) -> &'static str {
        "rbitcoin-wallet"
    }

    fn version(&self) -> &'static str {
        concat!("v", env!("CARGO_PKG_VERSION"))
    }

    fn core_version(&self) -> &'static str {
        "v32.1.0"
    }

    fn now(&self) -> Timestamp {
        // A clock before 1970 reads as the epoch.
        let since_epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        Timestamp {
            secs: i64::try_from(since_epoch.as_secs()).unwrap_or(i64::MAX),
            micros: since_epoch.subsec_micros(),
        }
    }
}
