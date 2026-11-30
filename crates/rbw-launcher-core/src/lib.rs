//! The launcher's logic: Bitcoin Core's process contract (`bitcoind`'s command line, files, exit statuses) in
//! front of a stock rbitcoin node. Built from step S6 of `docs/m0-plan.md` on. The product binary and the
//! conformance binary are thin `main`s over this library.
//!
//! * The option table ([`option_table`], [`register_options`], [`find_option`]): every option `bitcoind`
//!   32.1 registers, with Core's registration, flags and help text and our owner and disposition
//!   (`spec/07-launcher.md` section 3). It is generated; see `conformance/tools/gen_options.py`.
//! * The disposition engine ([`evaluate`]): what the parsed arguments mean on this node, as pure functions.
//!
//! Doc comments cite Bitcoin Core v32.1 as `core:<path>:<line>` and the specification by requirement id.

mod disposition;
mod options;
// Generated: one option per block and one help text per line keep a regeneration's diff readable, and
// rustfmt would rewrap it.
#[rustfmt::skip]
mod options_gen;

pub use disposition::{
    Finding, NodeConf, Verdict, evaluate, evaluate_option, node_network_name, pending_mappings,
};
pub use options::{
    Conversion, CoreDefault, Disposition, Mapping, OptionRow, Owner, find_option,
    is_sensitive_name, option_table, option_table_inputs, register_options,
};
