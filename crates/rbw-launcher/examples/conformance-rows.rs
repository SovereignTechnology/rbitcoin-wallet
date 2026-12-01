//! The product's launcher with one row of conformance mode answered through the hooks
//! (`spec/07-launcher.md` section 8; `docs/m0-plan.md` decision D14), for this crate's spawn tests of
//! the start Core's test framework makes: `-noconnect` and `connect=0`, which the product refuses
//! (decision D21) and the framework writes into every `bitcoin.conf`
//! (`core:test/functional/test_framework/util.py:556-557`), are `no_seeds=1` here. Everything else is
//! the product's own code, `ManagedNode` included. It is an example, not a binary of the package, so
//! the product never carries it; the conformance binary of step S14 answers for its whole table the
//! same way.

use std::process::ExitCode;

use rbw_launcher_core::{
    ArgsManager, Hooks, ManagedNode, NodeConf, OptionRow, ProductHooks, Timestamp, Verdict,
    launcher_main,
};

struct ConformanceRows;

impl Hooks for ConformanceRows {
    fn client_name(&self) -> &'static str {
        ProductHooks.client_name()
    }

    fn version(&self) -> &'static str {
        ProductHooks.version()
    }

    fn core_version(&self) -> &'static str {
        ProductHooks.core_version()
    }

    fn now(&self) -> Timestamp {
        ProductHooks.now()
    }

    fn conformance_verdicts(
        &self,
        option: &'static OptionRow,
        args: &ArgsManager,
        _product: &[Verdict],
    ) -> Option<Vec<Verdict>> {
        // Section 8: `-noconnect` / `connect=0` | refused | `no_seeds=1`.
        let values = args.get_args("-connect").ok()?;
        let nobody = args.is_arg_negated("-connect") || values == [b"0".to_vec()];
        if option.name != "-connect" || !nobody {
            return None;
        }
        // Parameter interaction has turned `-dnsseed` off unless the user turned it on
        // (core:src/init.cpp:807-812), and `-dnsseed=0` is `no_seeds=1` already.
        let seeds = args.get_bool_arg_or("-dnsseed", true).ok()?;
        let line = Verdict::NodeConf(NodeConf {
            key: "no_seeds",
            value: b"1".to_vec(),
            sensitive: false,
        });
        Some(seeds.then_some(line).into_iter().collect())
    }
}

fn main() -> ExitCode {
    launcher_main(&ConformanceRows, &mut ManagedNode::new())
}
