//! What Core checks between finding a method and running its body: the number of arguments and their
//! types. A port of the start of `RPCMethod::HandleRequest` (`core:src/rpc/util.cpp:644-666`) with
//! `IsValidNumArgs` (`:742-752`) and `RPCArg::MatchesType` (`:908-919`), reported the way
//! `ExecuteCommand` reports them (`core:src/rpc/server.cpp:879-894`).

use std::borrow::Cow;

use rbw_json::Value;

use crate::error::{RpcError, RpcErrorCode};
use crate::named::transform_named_arguments;
use crate::table::{Arg, Method};

/// `RPCMethod::IsValidNumArgs` (`core:src/rpc/util.cpp:742-752`): whether a call with `num_args`
/// positional values is neither too short nor too long. Too short means fewer values than the position
/// of the last argument that is not optional; too long means more than the method declares. Hidden
/// arguments count, and so does a value that is an explicit null.
pub fn is_valid_num_args(args: &[Arg], num_args: usize) -> bool {
    let num_required_args = args
        .iter()
        .rposition(|arg| !arg.optional)
        .map_or(0, |last| last.saturating_add(1));
    num_required_args <= num_args && num_args <= args.len()
}

/// The checks of `RPCMethod::HandleRequest` that come before the method body
/// (`core:src/rpc/util.cpp:653-666`), on positional `params`:
///
/// 1. A wrong number of arguments is `HelpResult{ToString()}` (`:653-655`), a `std::runtime_error` that
///    `ExecuteCommand` turns into -1 (`RPC_MISC_ERROR`) with the whole help text as the message
///    (`core:src/rpc/server.cpp:891-892`). `help` is that text.
/// 2. Every declared argument is matched against the value at its position, a missing trailing value
///    counting as null (`:657-663`). Mismatches are collected, and one or more make -3
///    (`RPC_TYPE_ERROR`): `Wrong type passed:` and a newline, then an object printed with an indent of 4
///    whose keys are `Position <n> (<names>)`, `n` from 1 and `<names>` the argument's whole name pattern,
///    and whose values are `JSON value of type <got> is not of expected type <want>` (`:661`, `:665`,
///    `:916`).
///
/// What passes: see [`Arg::matches_type`]. In short, an optional argument may be null, a required one
/// may not; `AMOUNT` and `RANGE` arguments and those with `skip_type_check` are not looked at here.
///
/// The message names arguments and JSON types and never holds a value from `params`.
pub fn check_arguments(args: &[Arg], help: &str, params: &Value) -> Result<(), RpcError> {
    if !is_valid_num_args(args, params.len()) {
        return Err(RpcError::new(RpcErrorCode::MiscError, help));
    }
    let mut arg_mismatch = Value::object();
    for (i, arg) in args.iter().enumerate() {
        if let Err(mismatch) = arg.matches_type(params.at(i)) {
            let key = format!("Position {} ({})", i.saturating_add(1), arg.names);
            // `arg_mismatch` is an object, the only thing `push_kv` checks.
            let _ = arg_mismatch.push_kv(key, Value::str(mismatch.to_string()));
        }
    }
    if !arg_mismatch.is_empty() {
        let mut message = b"Wrong type passed:\n".to_vec();
        message.extend_from_slice(&arg_mismatch.write_pretty(4));
        return Err(RpcError::new(RpcErrorCode::TypeError, message));
    }
    Ok(())
}

impl Method {
    /// [`is_valid_num_args`] for this method's arguments.
    pub fn is_valid_num_args(&self, num_args: usize) -> bool {
        is_valid_num_args(self.args, num_args)
    }

    /// [`check_arguments`] for this method: positional `params` against its arguments and help text.
    pub fn check_arguments(&self, params: &Value) -> Result<(), RpcError> {
        check_arguments(self.args, self.help, params)
    }

    /// Everything Core does with a request's `params` before the method body, in its order: a `params`
    /// object is converted to positional values (`core:src/rpc/server.cpp:884-885`,
    /// [`transform_named_arguments`]), anything else is taken as it is (`:887`), and the result is checked
    /// for count and types ([`check_arguments`]). Returns the positional parameters the body would see.
    ///
    /// `params` is what `JSONRPCRequest::parse` leaves (`core:src/rpc/request.cpp:249-256`): an array or
    /// an object, with an absent or null `params` already replaced by an empty array. The result is as
    /// long as what the caller gave: trailing arguments it left out stay left out.
    pub fn prepare<'a>(&self, params: &'a Value) -> Result<Cow<'a, Value>, RpcError> {
        let positional = if params.is_object() {
            Cow::Owned(transform_named_arguments(params, &self.arg_names())?)
        } else {
            Cow::Borrowed(params)
        };
        self.check_arguments(&positional)?;
        Ok(positional)
    }
}
