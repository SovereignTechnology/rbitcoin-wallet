//! The method table: what Core's `RPCMethod` and `RPCArg` hold about each of Core 32.1's 176 methods
//! (`core:src/rpc/util.h:168-293`, `:444-538`), joined with this project's routing overlay.
//!
//! The data is `table_gen.rs`, written by `conformance/tools/gen_rpc_model.py`. That file's header says
//! which fact comes from which record of Core and what proves it.

use rbw_json::{TypeError, VType, Value};

use crate::named::ArgName;
use crate::own::own_methods;
use crate::table_gen::{CORE_INPUTS, HELP_ORDER, METHODS, REPO_INPUTS, RESTORED_RUNS};

/// `RPCArg::Type` (`core:src/rpc/util.h:187-204`): the kinds Core checks arguments by. They are not JSON
/// types: two kinds are strings, three are objects, and two accept more than one JSON type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ArgKind {
    /// `OBJ`: an object with keys Core defines.
    Obj,
    /// `ARR`
    Arr,
    /// `STR`
    Str,
    /// `NUM`
    Num,
    /// `BOOL`
    Bool,
    /// `OBJ_NAMED_PARAMS`: an options object whose members may also be passed as top-level named
    /// parameters ([`Arg::members`]).
    ObjNamedParams,
    /// `OBJ_USER_KEYS`: an object whose keys the caller chooses, addresses for example.
    ObjUserKeys,
    /// `AMOUNT`: a number or a string, read by [`crate::amount_from_value`].
    Amount,
    /// `STR_HEX`: a string of hex digits.
    StrHex,
    /// `RANGE`: a number or an array of two numbers.
    Range,
}

impl ArgKind {
    /// Every kind, in the order of `core:src/rpc/util.h:187-204`.
    pub const ALL: [ArgKind; 10] = [
        ArgKind::Obj,
        ArgKind::Arr,
        ArgKind::Str,
        ArgKind::Num,
        ArgKind::Bool,
        ArgKind::ObjNamedParams,
        ArgKind::ObjUserKeys,
        ArgKind::Amount,
        ArgKind::StrHex,
        ArgKind::Range,
    ];

    /// `ExpectedType(RPCArg::Type)` (`core:src/rpc/util.cpp:874-906`): the one JSON type an argument of
    /// this kind must have, or `None` for the two kinds Core does not check before the method body runs.
    /// An `AMOUNT` is checked inside `AmountFromValue` and a `RANGE` inside `ParseRange`.
    pub const fn expected_type(self) -> Option<VType> {
        match self {
            ArgKind::StrHex | ArgKind::Str => Some(VType::Str),
            ArgKind::Num => Some(VType::Num),
            ArgKind::Amount | ArgKind::Range => None,
            ArgKind::Bool => Some(VType::Bool),
            ArgKind::Obj | ArgKind::ObjNamedParams | ArgKind::ObjUserKeys => Some(VType::Obj),
            ArgKind::Arr => Some(VType::Arr),
        }
    }

    /// What `RPCMethod::GetArgMap` reports as its fourth column (`core:src/rpc/util.cpp:851-852`):
    /// whether `bitcoin-cli` passes the argument on as a string instead of parsing it as JSON.
    pub const fn is_string(self) -> bool {
        matches!(self, ArgKind::Str | ArgKind::StrHex)
    }
}

/// One `RPCArg` (`core:src/rpc/util.h:186-293`), reduced to what Core's request handling reads: no
/// description, no default value, no inner layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Arg {
    /// `m_names`: the name, or several names separated by `|` of which every one is accepted in a named
    /// call. Core's error texts print this string whole.
    pub names: &'static str,
    /// `m_type`
    pub kind: ArgKind,
    /// `IsOptional()` (`core:src/rpc/util.cpp:932-939`): the argument has a default, a default hint, or
    /// is `Optional::OMITTED`.
    pub optional: bool,
    /// `m_opts.hidden`: accepted but left out of the help text, `stop`'s `wait` for example. A hidden
    /// argument still counts toward the number of arguments a method takes.
    pub hidden: bool,
    /// `m_opts.skip_type_check`: `MatchesType` accepts any JSON type.
    pub skip_type_check: bool,
    /// `m_opts.also_positional` (`core:src/rpc/util.h:174-182`), set on a member of an options object
    /// that may share its name with a positional argument. Core reads it only to allow the shared name,
    /// and sets it on some members that share none (`fundrawtransaction`'s `conf_target`). In request
    /// handling the entry that comes first in `argNames` claims a value passed by that name: where a
    /// positional twin exists (`send`, `sendall`) it is declared first and takes the value.
    pub also_positional: bool,
    /// For [`ArgKind::ObjNamedParams`], the members of the options object (`m_inner`): the named-only
    /// parameters. Empty for every other kind, whose inner layout Core does not read before the body.
    pub members: &'static [Arg],
}

impl Arg {
    /// `GetFirstName()` (`core:src/rpc/util.cpp:921-924`): the name the help text shows.
    pub fn first_name(&self) -> &'static str {
        self.names.split('|').next().unwrap_or(self.names)
    }

    /// `SplitString(m_names, '|')`: every accepted name, in order.
    pub fn all_names(&self) -> impl Iterator<Item = &'static str> {
        self.names.split('|')
    }

    /// `RPCArg::MatchesType` (`core:src/rpc/util.cpp:908-919`): the check Core runs on each argument
    /// before the method body. Passes when the check is skipped for this argument, when the argument is
    /// optional and the value null, and for the kinds without an expected type; otherwise the value's
    /// JSON type must be the expected one. The error's `Display` text is Core's
    /// `JSON value of type <got> is not of expected type <want>`.
    pub fn matches_type(&self, value: &Value) -> Result<(), TypeError> {
        if self.skip_type_check || (self.optional && value.is_null()) {
            return Ok(());
        }
        match self.kind.expected_type() {
            Some(want) if want != value.vtype() => Err(TypeError {
                got: value.vtype(),
                want,
            }),
            _ => Ok(()),
        }
    }
}

/// Which component answers a method: the `owner` column of `spec/02-rpc-overlay.toml`
/// (routing: `spec/01-transport.md` TR-080).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Owner {
    /// `wallet`: answered by the wallet process.
    Wallet,
    /// `gapfill`: the node lacks it; answered by the front.
    Gapfill,
    /// `local`: the node has a method of this name, but the front answers itself and never forwards.
    Local,
    /// `rewrite`: forwarded, with named fields of the reply replaced. No method has this owner today.
    Rewrite,
    /// `proxy`: forwarded; the node's result or error value is returned byte for byte.
    Proxy,
    /// `proxy-observed`: as `proxy`, and the reply is held until the wallet has processed the effect.
    ProxyObserved,
    /// `node-absent`: the node lacks it and the front does not supply it: `Method not found`.
    NodeAbsent,
}

impl Owner {
    /// The overlay's spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Owner::Wallet => "wallet",
            Owner::Gapfill => "gapfill",
            Owner::Local => "local",
            Owner::Rewrite => "rewrite",
            Owner::Proxy => "proxy",
            Owner::ProxyObserved => "proxy-observed",
            Owner::NodeAbsent => "node-absent",
        }
    }
}

/// The milestone whose exit gate first requires a method: the `milestone` column of
/// `spec/02-rpc-overlay.toml` (`spec/10-milestones.md`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Milestone {
    /// `M0`
    M0,
    /// `M1`
    M1,
    /// `M2`
    M2,
    /// `M3`
    M3,
    /// `M4`: legacy wallets (`spec/10-milestones.md`, after M2 and beside M3).
    M4,
    /// `late`: the optional tier.
    Late,
}

/// One RPC method, of Core 32.1 but for five of our own ([`own_methods`]): its `CRPCCommand`
/// (`core:src/rpc/server.h:41-83`) and `RPCMethod` (`core:src/rpc/util.h:444-538`), with the overlay's routing
/// columns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Method {
    /// `CRPCCommand::name`, the name on the wire.
    pub name: &'static str,
    /// `CRPCCommand::category`, lowercase as Core registers it; `hidden` for methods `help` does not list.
    pub category: &'static str,
    /// Who answers it.
    pub owner: Owner,
    /// When it is first required; of Core's methods `None` exactly for [`Owner::NodeAbsent`]. Our own have none.
    pub milestone: Option<Milestone>,
    /// `RPCMethod::m_args`: every argument, hidden ones included, in positional order.
    pub args: &'static [Arg],
    /// `RPCMethod::ToString()` (`core:src/rpc/util.cpp:779-840`): the answer to `help <name>` and the
    /// message of the error a wrong number of arguments gets.
    pub help: &'static str,
}

impl Method {
    /// Whether Core registers the method in the `hidden` category, which `help` without an argument and
    /// `getopenrpcinfo` without `show_hidden` leave out (`core:src/rpc/server.cpp:95`, `:910`).
    pub fn is_hidden(&self) -> bool {
        self.category == "hidden"
    }

    /// The first line of [`Method::help`]: the usage `help` without an argument lists
    /// (`core:src/rpc/server.cpp:107-108`).
    pub fn usage(&self) -> &'static str {
        self.help.split('\n').next().unwrap_or(self.help)
    }

    /// `RPCMethod::GetArgNames()` (`core:src/rpc/util.cpp:754-767`), which becomes
    /// `CRPCCommand::argNames`: each argument's names, preceded for an options object by its members as
    /// named-only entries. This is what [`crate::transform_named_arguments`] takes.
    pub fn arg_names(&self) -> Vec<ArgName<'static>> {
        arg_names(self.args)
    }
}

/// `RPCMethod::GetArgNames()` (`core:src/rpc/util.cpp:754-767`) for any argument list.
pub fn arg_names(args: &[Arg]) -> Vec<ArgName<'static>> {
    let mut out = Vec::new();
    for arg in args {
        if arg.kind == ArgKind::ObjNamedParams {
            out.extend(arg.members.iter().map(|member| ArgName {
                names: member.names,
                named_only: true,
            }));
        }
        out.push(ArgName {
            names: arg.names,
            named_only: false,
        });
    }
    out
}

/// The method called `name`, as `CRPCTable::execute` finds it (`core:src/rpc/server.cpp:869`): an exact,
/// case-sensitive match on the bytes. One of Core's, or of [`own_methods`].
pub fn method(name: impl AsRef<[u8]>) -> Option<&'static Method> {
    let name = name.as_ref();
    let find = |methods: &'static [Method]| {
        let at = methods.binary_search_by(|m| m.name.as_bytes().cmp(name));
        methods.get(at.ok()?)
    };
    find(&METHODS).or_else(|| find(own_methods()))
}

/// Every method of Core 32.1, hidden ones included, in the order of `CRPCTable::mapCommands`
/// (`core:src/rpc/server.h:91`): bytewise by name. `listCommands`, `getopenrpcinfo` and
/// `help dump_all_command_conversions` use this order.
pub fn methods() -> &'static [Method] {
    &METHODS
}

/// Every method, hidden ones included, in the order `CRPCTable::help` visits them
/// (`core:src/rpc/server.cpp:85-87`): bytewise by category followed by name.
pub fn methods_in_help_order() -> impl Iterator<Item = &'static Method> {
    HELP_ORDER
        .iter()
        .filter_map(|&i| METHODS.get(usize::from(i)))
}

/// Where the table came from, for the test that detects a stale `table_gen.rs` and for anyone auditing
/// it.
#[derive(Clone, Copy, Debug)]
pub struct Provenance {
    /// `(path from the repository root, sha256)` of each generator input kept in this repository.
    pub repo_inputs: &'static [(&'static str, &'static str)],
    /// `(path from the checkout's root, sha256)` of each file of Bitcoin Core v32.1 the generator read.
    pub core_inputs: &'static [(&'static str, &'static str)],
    /// How many runs of the recorded help texts, masked by the probe that recorded them, were restored
    /// from string literals of Core's source. Those bytes are Core's source, not a recording of the binary.
    pub restored_runs: usize,
}

/// The inputs `table_gen.rs` was generated from.
pub const PROVENANCE: Provenance = Provenance {
    repo_inputs: REPO_INPUTS,
    core_inputs: CORE_INPUTS,
    restored_runs: RESTORED_RUNS,
};
