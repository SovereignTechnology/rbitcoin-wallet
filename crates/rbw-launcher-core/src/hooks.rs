//! What differs between the product and the conformance build (`docs/m0-plan.md` decision D14;
//! `spec/07-launcher.md` section 8, LA-140).
//!
//! The launcher's logic is generic over [`Hooks`]. The product binary passes the zero-sized
//! [`ProductHooks`]; the conformance binary, a separate crate from step S14 on, passes its own, so that the
//! release binary holds none of its behaviour.

use std::time::{SystemTime, UNIX_EPOCH};

use rbw_args::ArgsManager;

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
/// printed, the clock, and what is done with an option the product treats differently under test.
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
