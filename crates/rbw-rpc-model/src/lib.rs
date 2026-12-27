//! Bitcoin Core 32.1's RPC surface as data, and the rules Core applies to a method's parameters before
//! the method runs. Built in step S7 of `docs/m0-plan.md`; the requirements are `spec/01-transport.md`
//! TR-040 to TR-043, TR-060 to TR-062 and TR-073.
//!
//! Everything that answers an RPC in this workspace (the edge for local and forwarded methods, the
//! workers for the rest) has to treat parameters exactly as Core does, down to the error text. This
//! crate is the one place those rules live:
//!
//! * the table: [`method`], [`methods`], [`methods_in_help_order`], each [`Method`] with its arguments
//!   by Core's own kinds ([`ArgKind`]), its help text, and who answers it ([`Owner`]);
//! * named arguments: [`transform_named_arguments`], and [`plan_named_arguments`] for callers that
//!   forward bytes;
//! * count and type checks: [`check_arguments`], or all of it in order with [`Method::prepare`];
//! * amounts: [`amount_from_value`], [`value_from_amount`], [`parse_fee_rate`];
//! * `help`: [`help()`], [`help_result`], [`dump_arg_map`];
//! * errors: [`RpcErrorCode`] and [`RpcError`];
//! * what Core does not have: [`own_methods`], which only [`method()`] finds.
//!
//! The source is Bitcoin Core v32.1; doc comments cite it as `core:<path>:<line>`. Pure data and pure
//! functions: no I/O, no logging, no dependency outside the workspace. The HTTP layer, the JSON-RPC
//! envelope, routing and every method body are elsewhere.
//!
//! # Where the table comes from
//!
//! `src/table_gen.rs` is written by `conformance/tools/gen_rpc_model.py` from the recorded `help` and
//! `getopenrpcinfo` of the 32.1 release binary, from Core's source, and from this project's routing
//! overlay. Its header and the generator's say which fact has which source and what proves it. Two
//! things a user of the table should know:
//!
//! * Argument kinds, aliases, hidden arguments and the members of options objects are parsed from Core's
//!   source, because no recording carries them in full, and then checked against every recording that
//!   carries part of them.
//! * The probe that recorded the help texts masked key-shaped runs in them. The generator restores each
//!   run from a string literal of the method's definition in Core's source and accepts the result only
//!   if masking it again gives the recording. [`PROVENANCE`] counts the restored runs; those bytes are
//!   Core's source, not a recording.
//!
//! # One place this is not Core
//!
//! When a `params` object has two or more keys that no parameter claims, Core reports
//! `Unknown named parameter <key>` for the first key of an `std::unordered_map`
//! (`core:src/rpc/server.cpp:842-844`): which one that is depends on the hash function of the C++
//! standard library the binary was built with. This crate names the key that came last in the request.
//! With one unknown key, which is all Core's own tests send, there is no difference.
//!
//! # Panics and privacy
//!
//! No function here panics, whatever its input, and none recurses on input depth beyond what
//! `rbw_json::Value` itself does when cloned. Parameters can hold private keys and descriptors: no
//! error message built here contains a parameter value. A message contains at most a parameter NAME from
//! the request, where Core's text has one.

mod amount;
mod check;
mod error;
mod help;
mod named;
mod own;
mod table;
// Generated: one method per block and one help text per line, so that the diff of a regeneration can be
// read. rustfmt would rewrap it.
#[rustfmt::skip]
mod table_gen;

pub use amount::{
    COIN, MAX_MONEY, amount_from_value, amount_from_value_decimals, amount_text, money_range,
    parse_fee_rate, value_from_amount,
};
pub use check::{check_arguments, is_valid_num_args};
pub use error::{RpcError, RpcErrorCode};
pub use help::{
    ArgMapEntry, DUMP_ALL_COMMAND_CONVERSIONS, arg_map, dump_arg_map, help, help_result,
};
pub use named::{ArgName, Slot, plan_named_arguments, transform_named_arguments};
pub use own::own_methods;
pub use table::{
    Arg, ArgKind, Method, Milestone, Owner, PROVENANCE, Provenance, arg_names, method, methods,
    methods_in_help_order,
};
