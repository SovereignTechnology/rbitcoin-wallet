//! The launcher's logic: Bitcoin Core's process contract (`bitcoind`'s command line, files, exit statuses) in
//! front of a stock rbitcoin node. Built from step S6 of `docs/m0-plan.md` on. The product binary and the
//! conformance binary are thin `main`s over this library ([`launcher_main`]).
//!
//! * The option table ([`option_table`], [`register_options`], [`find_option`]): every option `bitcoind`
//!   32.1 registers, with Core's registration, flags and help text and our owner and disposition
//!   (`spec/07-launcher.md` section 3). It is generated; see `conformance/tools/gen_options.py`.
//! * The disposition engine ([`evaluate`]): what the parsed arguments mean on this node, as pure functions.
//! * The start sequence ([`run`]): everything `bitcoind` does before it would start a child process: the
//!   command line, the configuration files, the data directory and its locks, `settings.json`, the pid
//!   file, `debug.log`, `-help`, `-version` and Core's init errors, in Core's order. It ends at a seam,
//!   [`Children`], where later steps start the node and the RPC front.
//! * [`Hooks`]: what differs between the product and the conformance build.
//!
//! Doc comments cite Bitcoin Core v32.1 as `core:<path>:<line>` and the specification by requirement id.
//!
//! # What the launcher prints and reads
//!
//! Every byte it writes to standard output or standard error goes through the private module `output`,
//! which also holds the last check that no value of a `SENSITIVE` option leaves the process
//! (`spec/07-launcher.md` LA-027). It reads one environment variable, `HOME`, in
//! [`home_from_environment`]. Nothing in the start sequence panics, whatever the command line, the
//! configuration files and `settings.json` hold: an init error is always Core's `Error: ` line and exit
//! status 1.

mod disposition;
mod files;
mod hooks;
mod log;
mod options;
// Generated: one option per block and one help text per line keep a regeneration's diff readable, and
// rustfmt would rewrap it.
#[rustfmt::skip]
mod options_gen;
mod output;
mod start;

pub use disposition::{
    Finding, NodeConf, Verdict, evaluate, evaluate_option, node_network_name, pending_mappings,
};
pub use files::{DirLock, LockError, PidFile, lock_directory, sys_error_string};
pub use hooks::{Hooks, ProductHooks, Timestamp};
pub use log::{
    Categories, Entry, LOG_CATEGORIES, Level, LogConfig, SourceLoc, format_entry, shrink_debug_file,
};
pub use options::{
    Conversion, CoreDefault, Disposition, Mapping, OptionRow, Owner, find_option,
    is_sensitive_name, option_table, option_table_inputs, register_options,
};
pub use start::{
    Children, NoChildren, StartContext, default_data_dir, home_from_environment, launcher_main,
    run, usage_text,
};
