//! The two kinds of scripts with their limits, and what a caller says about its keys.

use crate::satisfy::Availability;

/// `MiniscriptContext` (`core:src/script/miniscript.h:253-256`): the kind of script.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MiniscriptContext {
    /// The witness script of a P2WSH output.
    P2wsh,
    /// A leaf of a taproot tree.
    Tapscript,
}

/// `MAX_STANDARD_TX_WEIGHT` (`core:src/policy/policy.h:38`).
pub const MAX_STANDARD_TX_WEIGHT: usize = 400_000;

/// `MAX_STANDARD_P2WSH_STACK_ITEMS` (`core:src/policy/policy.h:54`).
pub const MAX_STANDARD_P2WSH_STACK_ITEMS: u32 = 100;

/// `MAX_STANDARD_P2WSH_SCRIPT_SIZE` (`core:src/policy/policy.h:60`).
pub const MAX_STANDARD_P2WSH_SCRIPT_SIZE: usize = 3600;

/// `MAX_OPS_PER_SCRIPT` (`core:src/script/script.h:32`).
pub const MAX_OPS_PER_SCRIPT: u32 = 201;

/// `MAX_STACK_SIZE` (`core:src/script/script.h:44`).
pub const MAX_STACK_SIZE: u32 = 1000;

/// `TX_BODY_LEEWAY_WEIGHT` (`core:src/script/miniscript.h:273-280`): a transaction without its witness. It has the version
/// and lock time, the number of inputs, one input, the number of outputs, and one P2WSH output, at a weight of four each,
/// and the marker and flag.
const TX_BODY_LEEWAY_WEIGHT: usize = ((4 + 4) + 1 + (36 + 4 + 1) + 1 + (8 + 1 + 1 + 33)) * 4 + 2;

/// `TAPROOT_CONTROL_MAX_SIZE` (`core:src/script/interpreter.h:244-247`).
const TAPROOT_CONTROL_MAX_SIZE: usize = 33 + 32 * 128;

/// `MAX_TAPSCRIPT_SAT_SIZE` (`core:src/script/miniscript.h:270-271`, `:281-282`): the largest witness without the script: 1000
/// signatures with a sighash type, and a control block.
const MAX_TAPSCRIPT_SAT_SIZE: usize = 3 + (1 + 65) * 1000 + 3 + TAPROOT_CONTROL_MAX_SIZE;

/// `MaxScriptSize` in tapscript (`core:src/script/miniscript.h:287-293`), where 5 is the size of the size.
const MAX_TAPSCRIPT_SIZE: usize =
    MAX_STANDARD_TX_WEIGHT - TX_BODY_LEEWAY_WEIGHT - MAX_TAPSCRIPT_SAT_SIZE - 5;

impl MiniscriptContext {
    /// `IsTapscript` (`core:src/script/miniscript.h:258-266`).
    pub const fn is_tapscript(self) -> bool {
        match self {
            Self::P2wsh => false,
            Self::Tapscript => true,
        }
    }

    /// `MaxScriptSize` (`core:src/script/miniscript.h:283-296`).
    pub const fn max_script_size(self) -> usize {
        match self {
            Self::P2wsh => MAX_STANDARD_P2WSH_SCRIPT_SIZE,
            Self::Tapscript => MAX_TAPSCRIPT_SIZE,
        }
    }
}

/// What every one of Core's contexts has that makes a [`Node`](crate::Node): the kind of script, and an order of keys.
pub trait Context {
    /// A key. It may be a number that stands for one.
    type Key;

    /// `MsContext`.
    fn ms_context(&self) -> MiniscriptContext;

    /// `KeyCompare`: whether `a` is before `b`. Two keys of which neither is before the other are the same, for
    /// [`Node::check_duplicate_key`](crate::Node::check_duplicate_key).
    fn key_compare(&self, a: &Self::Key, b: &Self::Key) -> bool;
}

/// What [`from_string`](crate::from_string) asks for.
pub trait FromStringContext: Context {
    /// `FromString`: the key with this text. `None` refuses the whole miniscript.
    fn key_from_string(&mut self, text: &str) -> Option<Self::Key>;
}

/// What [`from_script`](crate::from_script) asks for.
pub trait FromScriptContext: Context {
    /// `FromPKBytes`: the key that is pushed as these bytes, which are 32 or 33 in either kind of script. `None` refuses the
    /// whole script.
    fn key_from_pk_bytes(&mut self, bytes: &[u8]) -> Option<Self::Key>;

    /// `FromPKHBytes`: the key with this hash, which is 20 bytes. `None` refuses the whole script.
    fn key_from_pkh_bytes(&mut self, hash: &[u8]) -> Option<Self::Key>;
}

/// What [`Node::to_script`](crate::Node::to_script) asks for.
pub trait ToScriptContext {
    /// A key.
    type Key;

    /// `ToPKBytes`: the key as it is pushed. `None`, which Core has not, is for a key the context does not know.
    fn to_pk_bytes(&self, key: &Self::Key) -> Option<Vec<u8>>;

    /// `ToPKHBytes`: the hash of the key.
    fn to_pkh_bytes(&self, key: &Self::Key) -> Option<Vec<u8>>;
}

/// What [`Node::write_string`](crate::Node::write_string) asks for.
pub trait ToStringContext {
    /// A key.
    type Key;

    /// `ToString`: gives the text of the key to `out`, in one piece or more, and says whether there is a private key in it.
    /// `None` is for a key that has no such text.
    fn write_key(&self, key: &Self::Key, out: &mut dyn FnMut(&str)) -> Option<bool>;
}

/// What [`Node::satisfy`](crate::Node::satisfy) asks for: the part of Core's `Satisfier`, `WshSatisfier` and `TapSatisfier`
/// (`core:src/script/sign.cpp:415-543`) that `Satisfy` uses. A signer implements it together with [`FromScriptContext`], as
/// Core's do, and calls [`from_script`](crate::from_script) first.
///
/// The methods take `&mut self` where Core's write to the `SignatureData` they refer to. Each key is asked for once for every
/// place it is in, also in branches that are not chosen, in the order Core asks.
pub trait Satisfier: Context {
    /// `ToPKBytes` (`core:src/script/sign.cpp:455-456`): the key, for the witness of a `pk_h()`.
    fn to_pk_bytes(&self, key: &Self::Key) -> Vec<u8>;

    /// `Sign` (`core:src/script/sign.cpp:501-507`, `:536-542`): a signature of this key, with its sighash type. The bytes are
    /// ignored when it is not available.
    fn sign(&mut self, key: &Self::Key) -> (Availability, Vec<u8>);

    /// `CheckAfter` (`core:src/script/sign.cpp:459`): whether the transaction satisfies this argument of
    /// `OP_CHECKLOCKTIMEVERIFY`.
    fn check_after(&mut self, value: u32) -> bool;

    /// `CheckOlder` (`core:src/script/sign.cpp:460`): whether the input satisfies this argument of `OP_CHECKSEQUENCEVERIFY`.
    fn check_older(&mut self, value: u32) -> bool;

    /// `SatSHA256` (`core:src/script/sign.cpp:463-465`): what has this hash. The other three are the same for other hashes.
    fn sat_sha256(&mut self, hash: &[u8]) -> (Availability, Vec<u8>);

    /// `SatRIPEMD160` (`core:src/script/sign.cpp:466-468`).
    fn sat_ripemd160(&mut self, hash: &[u8]) -> (Availability, Vec<u8>);

    /// `SatHASH256` (`core:src/script/sign.cpp:469-471`).
    fn sat_hash256(&mut self, hash: &[u8]) -> (Availability, Vec<u8>);

    /// `SatHASH160` (`core:src/script/sign.cpp:472-474`).
    fn sat_hash160(&mut self, hash: &[u8]) -> (Availability, Vec<u8>);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes() {
        assert_eq!(TX_BODY_LEEWAY_WEIGHT, 378);
        assert_eq!(MAX_TAPSCRIPT_SAT_SIZE, 70_135);
        assert_eq!(MiniscriptContext::P2wsh.max_script_size(), 3600);
        let tapscript = MiniscriptContext::Tapscript.max_script_size();
        assert_eq!(tapscript, 329_482);
        // The size of the size has 5 bytes from 65536 on.
        assert!(tapscript + 5 > 0xffff);
    }
}
