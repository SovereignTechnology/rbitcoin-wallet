//! The launcher's logic: Bitcoin Core's process contract (`bitcoind`'s command line, files, exit statuses) in
//! front of a stock rbitcoin node. Built from step S6 of `docs/m0-plan.md` on. The product binary and the
//! conformance binary are thin `main`s over this library ([`launcher_main`]).
//!
//! * The option table ([`option_table`], [`register_options`], [`find_option`]): every option `bitcoind`
//!   32.1 registers, with Core's registration, flags and help text and our owner and disposition
//!   (`spec/07-launcher.md` section 3). It is generated; see `conformance/tools/gen_options.py`.
//! * The disposition engine ([`evaluate`]): what the parsed arguments mean on this node, as pure
//!   functions: Core's parameter interaction ([`init_parameter_interaction`]), then for each option a
//!   refusal, Core's own error for a bad value, a warning, the node's conf lines or the owner process.
//! * The start sequence ([`run`]): everything `bitcoind` does before it would start a child process: the
//!   command line, the configuration files, the data directory and its locks, `settings.json`, the pid
//!   file, `debug.log`, `-help`, `-version` and Core's init errors, in Core's order; then the seam,
//!   [`Children`], and Core's shutdown.
//! * Managed mode ([`ManagedNode`]): the node's version check against the versioned key table
//!   ([`NodeKeyTable`]), its conf file, its start, its supervision, the signals and the shutdown order
//!   (`spec/07-launcher.md` sections 1 and 4).
//! * The RPC front ([`ManagedChildren`], the product's [`Children`]; step S14): the edge's configuration
//!   from Core's RPC server options ([`rpc_options`]), the RPC server's listening sockets, which the
//!   launcher binds and hands to the edge ([`RpcListeners`]), the edge's start over its control channel,
//!   the cookie file ([`CookieFile`]) and the order of the shutdown (`spec/07-launcher.md` sections 3.7
//!   and 10b).
//! * The graphical interface that has started the launcher (the private module `gui`): the control channel to it, the
//!   settings it may change, and what it is told (`spec/07-launcher.md` section 10.2).
//! * [`Hooks`]: what differs between the product and the conformance build.
//!
//! Doc comments cite Bitcoin Core v32.1 as `core:<path>:<line>` and the specification by requirement id.
//!
//! # What the launcher prints and reads
//!
//! Every byte it writes to standard output or standard error goes through the private module `output`,
//! which also holds the last check that no value of a `SENSITIVE` option leaves the process
//! (`spec/07-launcher.md` LA-027). It reads three environment variables, `HOME`, `XDG_DATA_HOME` and
//! `XDG_RUNTIME_DIR`, in [`Environment::from_process`]. Every program it executes is started in the
//! private module `exec`, with a cleared environment. Nothing panics, whatever the command line, the
//! configuration files, `settings.json` and the node hold: an init error is always Core's `Error: ` line
//! and exit status 1.

mod address_book;
mod asmap;
mod block_files;
mod cookie;
mod daemon;
mod disk_space;
mod disposition;
mod edge;
mod edge_config;
mod exec;
mod files;
mod gui;
mod handoff;
mod health;
mod hooks;
mod interaction;
mod listeners;
mod log;
mod managed;
mod mappings;
mod netaddr;
mod node_conf;
mod node_keys;
mod node_options;
mod notify;
mod open_files;
mod options;
// Generated: one option per block and one help text per line keep a regeneration's diff readable, and
// rustfmt would rewrap it.
#[rustfmt::skip]
mod options_gen;
mod order;
mod output;
mod own_child;
mod services;
mod signals;
mod signer;
mod start;
mod wallets;

pub use cookie::{CookieFile, WrittenCookie, interpret_perm_string, perms_to_symbolic_string};
pub use disposition::{
    Finding, NodeConf, Overrides, StartCall, Verdict, evaluate, evaluate_option, evaluate_with,
    node_network_name, pending_mappings,
};
pub use edge::ManagedChildren;
pub use edge_config::{
    EdgeSetup, Entropy, HTTP_SERVER_ERROR, LogLine, RpcOptionsError, check_parameter_interaction,
    edge_config, rpc_options,
};
pub use exec::CHILD_ENVIRONMENT;
pub use files::{DirLock, LockError, PidFile, lock_directory, sys_error_string};
pub use health::{FileId, HEALTH_TIMEOUT, file_id, is_alive, progress, read_listener_addr};
pub use hooks::{Hooks, ProductHooks, Timestamp};
pub use interaction::init_parameter_interaction;
pub use listeners::{Binder, RpcListeners};
pub use log::{
    Categories, Entry, LOG_CATEGORIES, Level, LogConfig, SourceLoc, format_entry, shrink_debug_file,
};
pub use managed::{ManagedNode, NodeLink};
pub use mappings::conformance_listeners;
pub use node_conf::{
    ConfLine, LAUNCHER_KEYS, NODE_CONF_NAME, NODE_DATADIR_NAME, NodeEndpoints, SocketDir,
    UNIX_SOCKET_PATH_MAX, conf_lines, ensure_node_datadir, listener_of, make_socket_dir,
    remove_socket_dir, render, socket_path_fits, tcp_listeners, write_private,
};
pub use node_keys::{KeyType, NodeKeyTable, parse_version_line};
pub use open_files::{OpenFiles, check_open_files};
pub use options::{
    Conversion, CoreDefault, Disposition, LAUNCHER_OPTIONS, Mapping, OptionRow, Owner, find_option,
    is_sensitive_name, option_table, option_table_inputs, register_launcher_options,
    register_options,
};
pub use order::{CoreStep, check_host_port_options};
/// The arguments as [`Hooks::conformance_verdicts`] is handed them.
pub use rbw_args::ArgsManager;
pub use signals::Signals;
pub use start::{
    Children, Environment, NoChildren, StartContext, default_data_dir, launcher_main, run,
    usage_text,
};
