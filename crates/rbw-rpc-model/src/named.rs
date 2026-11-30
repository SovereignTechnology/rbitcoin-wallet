//! Named arguments: a port of `transformNamedArguments` (`core:src/rpc/server.cpp:745-847`).

use std::collections::HashMap;

use rbw_json::Value;

use crate::error::{RpcError, RpcErrorCode};

/// One entry of `CRPCCommand::argNames` (`core:src/rpc/server.h:68-78`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArgName<'a> {
    /// The parameter's name, or several accepted names separated by `|`.
    pub names: &'a str,
    /// Whether the parameter can only be passed by name. Named-only parameters are collected into one
    /// options object, which takes the position of the next entry that is not named-only.
    pub named_only: bool,
}

/// Where one positional parameter of a transformed request comes from. Indexes refer to the members of
/// the `params` object in request order, so a caller that holds the members' byte spans
/// (`rbw_json::scan_members`) can build the positional array without re-serializing a value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Slot {
    /// A gap before a later parameter, filled with JSON `null` (`core:src/rpc/server.cpp:797-802`).
    Null,
    /// The value of the member at this index.
    Member(usize),
    /// An options object made of the members at these indexes, under the keys the request used, in the
    /// order of the method's named-only parameters (`core:src/rpc/server.cpp:785-793`, `:820-823`).
    Options(Vec<usize>),
    /// The element at this index of the `args` array (`core:src/rpc/server.cpp:829-840`).
    Positional(usize),
}

/// `"Parameter " + a + middle + b`, and the other texts of `transformNamedArguments`, as -8.
fn invalid(parts: &[&[u8]]) -> RpcError {
    RpcError::new(RpcErrorCode::InvalidParameter, parts.concat())
}

/// The request's named parameters still unclaimed: Core's `argsIn`, an
/// `std::unordered_map<std::string, const UniValue*>` (`core:src/rpc/server.cpp:753`).
struct Unclaimed<'a> {
    index: HashMap<&'a [u8], usize>,
    present: Vec<bool>,
}

impl<'a> Unclaimed<'a> {
    /// `core:src/rpc/server.cpp:754-759`: a key that occurs twice is an error naming it.
    fn new(keys: &'a [Vec<u8>]) -> Result<Unclaimed<'a>, RpcError> {
        let mut index = HashMap::with_capacity(keys.len());
        for (i, key) in keys.iter().enumerate() {
            if index.insert(key.as_slice(), i).is_some() {
                return Err(invalid(&[b"Parameter ", key, b" specified multiple times"]));
            }
        }
        Ok(Unclaimed {
            index,
            present: vec![true; keys.len()],
        })
    }

    /// `argsIn.find(name)`.
    fn find(&self, name: &[u8]) -> Option<usize> {
        let i = *self.index.get(name)?;
        self.present.get(i).copied().unwrap_or(false).then_some(i)
    }

    /// `argsIn.erase(it)`.
    fn erase(&mut self, i: usize) {
        if let Some(slot) = self.present.get_mut(i) {
            *slot = false;
        }
    }

    /// `argsIn.begin()` of what is left (`core:src/rpc/server.cpp:843`), as far as that can be known:
    /// Core's map is unordered, so with two or more keys left the one it names depends on the hash
    /// function of the standard library it was built with. With one key left, the usual case, there is
    /// nothing to choose. Otherwise this picks the key that came LAST in the request.
    fn leftover(&self) -> Option<usize> {
        self.present.iter().rposition(|&p| p)
    }
}

/// Plans the conversion of a `params` object into positional parameters: a port of
/// `transformNamedArguments` (`core:src/rpc/server.cpp:745-847`) that says where each positional value
/// comes from instead of copying it. [`transform_named_arguments`] is this plan applied.
///
/// `params` is the request's `params` when it is an object; `arg_names` is the method's
/// `CRPCCommand::argNames` ([`crate::Method::arg_names`]). The errors are Core's, all with code -8
/// (`RPC_INVALID_PARAMETER`):
///
/// * `Parameter <key> specified multiple times` (`:757`): the object has the key twice;
/// * `Parameter <key> conflicts with parameter <option key>` (`:815`): a named-only parameter was given
///   together with the options object it belongs to;
/// * `Parameter <names> specified twice both as positional and named argument` (`:832`): the `args` array
///   reaches the first parameter that was also given by name. `<names>` is that parameter's whole name
///   pattern, aliases included;
/// * `Unknown named parameter <key>` (`:843`): a key no parameter claims.
///
/// What Core does that a reader may not expect, and this keeps:
///
/// * a gap is filled with null only when a later parameter was given; trailing gaps are left out, so the
///   result can be shorter than the method's argument list (`:797-802`);
/// * a member named `args` that is not an array is dropped without an error (`:829-830`), unless the
///   method has a parameter of that name;
/// * the `args` array may be longer than the argument list; every element is passed on (`:836`);
/// * a name that a positional parameter shares with a member of an options object (`also_positional`)
///   is claimed by whichever of the two comes first in `argNames`. In Core 32.1 that is the positional
///   parameter (`send` and `sendall` declare `conf_target`, `estimate_mode` and `fee_rate` before their
///   options object): a named `conf_target` of `send` becomes the second positional value, not a member
///   of `options`;
/// * with two or more unknown keys, Core names the first of an unordered map. This names the last one
///   in the request; see the note on that in the crate documentation.
pub fn plan_named_arguments(
    params: &Value,
    arg_names: &[ArgName<'_>],
) -> Result<Vec<Slot>, RpcError> {
    // `in.params.getKeys()` (`:751`) throws a `UniValue::type_error` for anything but an object, which
    // `ExecuteCommand` would report as -3 (`:889-890`).
    let keys = params
        .get_keys()
        .map_err(|e| RpcError::new(RpcErrorCode::TypeError, e.to_string()))?;
    let mut args_in = Unclaimed::new(keys)?;
    let key_of = |i: usize| keys.get(i).map_or(&[][..], Vec::as_slice);

    let mut out: Vec<Slot> = Vec::new();
    let mut hole: usize = 0;
    let mut initial_hole_size: usize = 0;
    let mut initial_param: Option<&str> = None;
    let mut options: Vec<usize> = Vec::new();
    for arg in arg_names {
        let found = arg
            .names
            .split('|')
            .find_map(|name| args_in.find(name.as_bytes()));

        // Named-only parameters go into a temporary options object, which is pushed as the next
        // positional argument.
        if arg.named_only {
            if let Some(i) = found {
                // Core also guards against the key being in `options` already (`:787`); a key is in
                // `argsIn` once and is erased when taken, so that cannot happen.
                options.push(i);
                args_in.erase(i);
            }
            continue;
        }

        if !options.is_empty() || found.is_some() {
            // Fill the hole between specified parameters with nulls, but not at the end.
            out.extend(std::iter::repeat_n(Slot::Null, hole));
            hole = 0;
            if initial_param.is_none() {
                initial_param = Some(arg.names);
            }
        } else {
            hole = hole.saturating_add(1);
            if out.is_empty() {
                initial_hole_size = hole;
            }
        }

        if let Some(i) = found {
            if let Some(&first_option) = options.first() {
                return Err(invalid(&[
                    b"Parameter ",
                    key_of(i),
                    b" conflicts with parameter ",
                    key_of(first_option),
                ]));
            }
            out.push(Slot::Member(i));
            args_in.erase(i);
        }
        if !options.is_empty() {
            out.push(Slot::Options(std::mem::take(&mut options)));
        }
    }

    // A leftover "args" member is the source of leading positional arguments; named ones follow.
    if let Some(i) = args_in.find(b"args") {
        args_in.erase(i);
        let positional = params.values().get(i).filter(|v| v.is_array());
        if let Some(positional) = positional {
            if let Some(name) = initial_param.filter(|_| initial_hole_size < positional.len()) {
                return Err(invalid(&[
                    b"Parameter ",
                    name.as_bytes(),
                    b" specified twice both as positional and named argument",
                ]));
            }
            let named = std::mem::take(&mut out);
            out.extend((0..positional.len()).map(Slot::Positional));
            out.extend(named.into_iter().skip(positional.len()));
        }
    }

    match args_in.leftover() {
        Some(i) => Err(invalid(&[b"Unknown named parameter ", key_of(i)])),
        None => Ok(out),
    }
}

/// `transformNamedArguments` (`core:src/rpc/server.cpp:745-847`): the positional `params` array Core
/// builds from a `params` object, or Core's error. See [`plan_named_arguments`] for the rules.
///
/// Core calls this only when `params` is an object (`core:src/rpc/server.cpp:884-888`); an array is
/// passed to the method as it is, which is what [`crate::Method::prepare`] does. Given anything but an
/// object this answers the -3 that `getKeys` would raise in Core, rather than lose the parameters.
pub fn transform_named_arguments(
    params: &Value,
    arg_names: &[ArgName<'_>],
) -> Result<Value, RpcError> {
    let plan = plan_named_arguments(params, arg_names)?;
    let keys = params.keys();
    let values = params.values();
    let args = keys
        .iter()
        .position(|k| k == b"args")
        .and_then(|i| values.get(i));

    let mut out = Value::array();
    for slot in plan {
        let value = match slot {
            Slot::Null => Value::NULL,
            Slot::Member(i) => values.get(i).cloned().unwrap_or_default(),
            Slot::Positional(i) => args.map(|a| a.at(i).clone()).unwrap_or_default(),
            Slot::Options(members) => {
                let mut options = Value::object();
                for i in members {
                    if let (Some(key), Some(value)) = (keys.get(i), values.get(i)) {
                        // `options` is an object, the only thing `push_kv_end` checks.
                        let _ = options.push_kv_end(key.clone(), value.clone());
                    }
                }
                options
            }
        };
        // `out` is an array, the only thing `push` checks.
        let _ = out.push(value);
    }
    Ok(out)
}
