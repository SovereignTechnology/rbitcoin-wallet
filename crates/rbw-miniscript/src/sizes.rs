//! The number of opcodes, the size of the stack, the size of the witness and the length of the script
//! (`core:src/script/miniscript.h:363-526`, `:617-626`, `:1003-1244`, `core:src/script/miniscript.cpp:264-296`).
//!
//! Core adds in 32 bits and would wrap. Nothing that is valid comes near; here a sum stays at the largest number.

use rbw_keys::Script;

use crate::context::MiniscriptContext;
use crate::node::{Fragment, Node};
use crate::types::{Type, mst};

/// What is computed for the ways through a script: one way after another, and one of two.
pub(crate) trait Traces: Copy {
    /// `operator+`.
    fn then(self, next: Self) -> Self;
    /// `operator|`.
    fn or(self, other: Self) -> Self;
}

/// `MaxInt` (`core:src/script/miniscript.h:363-387`): the maximum of a list of numbers, which may be empty.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct MaxInt(Option<u32>);

impl MaxInt {
    const NONE: Self = Self(None);

    const fn of(value: u32) -> Self {
        Self(Some(value))
    }

    pub(crate) fn value(self) -> Option<u32> {
        self.0
    }
}

impl Traces for MaxInt {
    fn then(self, next: Self) -> Self {
        Self(self.0.zip(next.0).map(|(a, b)| a.saturating_add(b)))
    }

    fn or(self, other: Self) -> Self {
        Self(self.0.max(other.0))
    }
}

/// `Ops` (`core:src/script/miniscript.h:389-398`).
#[derive(Clone, Copy)]
pub(crate) struct Ops {
    /// The opcodes that are no pushes.
    pub(crate) count: u32,
    /// The keys of the `OP_CHECKMULTISIG`s that are run to satisfy it.
    pub(crate) sat: MaxInt,
    /// The same to dissatisfy it.
    dsat: MaxInt,
}

/// `SatInfo` (`core:src/script/miniscript.h:400-505`): how a set of ways through a script changes the stack. `None` is the empty
/// set. The first number is how many elements are removed at most, and the second how many more there are at most during the
/// run than at the end.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct SatInfo(Option<(i32, i32)>);

impl Traces for SatInfo {
    fn then(self, next: Self) -> Self {
        Self(
            self.0
                .zip(next.0)
                .map(|(a, b)| (a.0.saturating_add(b.0), b.1.max(b.0.saturating_add(a.1)))),
        )
    }

    fn or(self, other: Self) -> Self {
        match (self.0, other.0) {
            (None, _) => other,
            (_, None) => self,
            (Some(a), Some(b)) => Self(Some((a.0.max(b.0), a.1.max(b.1)))),
        }
    }
}

impl SatInfo {
    const NONE: Self = Self(None);
    const EMPTY: Self = Self::of(0, 0);
    const PUSH: Self = Self::of(-1, 0);
    const HASH: Self = Self::of(0, 0);
    const NOP: Self = Self::of(0, 0);
    const IF: Self = Self::of(1, 1);
    const BINARY_OP: Self = Self::of(1, 1);
    const OP_DUP: Self = Self::of(-1, 0);
    const OP_IFDUP_NONZERO: Self = Self::of(-1, 0);
    const OP_IFDUP_ZERO: Self = Self::of(0, 0);
    const OP_EQUALVERIFY: Self = Self::of(2, 2);
    const OP_EQUAL: Self = Self::of(1, 1);
    const OP_SIZE: Self = Self::of(-1, 0);
    const OP_CHECKSIG: Self = Self::of(1, 1);
    const OP_0NOTEQUAL: Self = Self::of(0, 0);
    const OP_VERIFY: Self = Self::of(1, 1);

    const fn of(netdiff: i32, exec: i32) -> Self {
        Self(Some((netdiff, exec)))
    }

    /// One opcode after another.
    fn all(parts: &[Self]) -> Self {
        parts
            .iter()
            .fold(Self::EMPTY, |before, part| before.then(*part))
    }

    /// `NetDiff`, if the set is not empty.
    pub(crate) fn net_diff(self) -> Option<i32> {
        self.0.map(|(netdiff, _)| netdiff)
    }

    /// `Exec`, if the set is not empty.
    pub(crate) fn exec(self) -> Option<i32> {
        self.0.map(|(_, exec)| exec)
    }
}

/// `StackSize` (`core:src/script/miniscript.h:507-517`).
#[derive(Clone, Copy)]
pub(crate) struct StackSize {
    pub(crate) sat: SatInfo,
    dsat: SatInfo,
}

/// `WitnessSize` (`core:src/script/miniscript.h:519-526`).
#[derive(Clone, Copy)]
pub(crate) struct WitnessSize {
    pub(crate) sat: MaxInt,
    dsat: MaxInt,
}

/// What an expression is made of, as the functions here take it.
pub(crate) struct Parts<'a, K> {
    pub(crate) fragment: Fragment,
    pub(crate) context: MiniscriptContext,
    pub(crate) k: u32,
    pub(crate) n_keys: usize,
    pub(crate) subs: &'a [Node<K>],
}

fn to_u32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

fn to_i32(n: usize) -> i32 {
    i32::try_from(n).unwrap_or(i32::MAX)
}

/// `BuildScript(n).size()`: how many bytes push a number.
pub(crate) fn number_size(n: usize) -> usize {
    Script::new()
        .int(i64::try_from(n).unwrap_or(i64::MAX))
        .len()
}

/// The table of `thresh` (`core:src/script/miniscript.h:1061-1073`, `:1164-1188`, `:1231-1241`): for each number of subexpressions
/// that are satisfied, the ways in which the others are dissatisfied. The pairs are the satisfactions and dissatisfactions
/// of the subexpressions, and `add` comes after each but the first. Core fills in all numbers; here it ends with `k`, the last
/// one that is asked for.
fn thresh_table<T: Traces>(subs: impl Iterator<Item = (T, T)>, k: u32, empty: T, add: T) -> Vec<T> {
    let columns = usize::try_from(k).unwrap_or(usize::MAX).saturating_add(1);
    let mut sats = vec![empty];
    for (index, (sat, dsat)) in subs.enumerate() {
        let after = if index == 0 { empty } else { add };
        let mut next = Vec::with_capacity(sats.len().saturating_add(1));
        let mut fewer: Option<T> = None;
        for same in sats {
            let dissatisfied = same.then(dsat);
            next.push(match fewer {
                None => dissatisfied.then(after),
                Some(fewer) => dissatisfied.or(fewer.then(sat)).then(after),
            });
            fewer = Some(same);
        }
        if next.len() < columns {
            next.extend(fewer.map(|fewer| fewer.then(sat).then(after)));
        }
        sats = next;
    }
    sats
}

impl<K> Parts<'_, K> {
    /// The entries of a table of `thresh` for `k` and for 0.
    fn threshold_and_none<T: Traces>(&self, table: &[T], nothing: T) -> (T, T) {
        let at = |index: usize| table.get(index).copied().unwrap_or(nothing);
        (at(usize::try_from(self.k).unwrap_or(usize::MAX)), at(0))
    }

    /// `CalcOps` (`core:src/script/miniscript.h:1004-1076`).
    pub(crate) fn ops(&self) -> Ops {
        use Fragment as F;
        const ZERO: MaxInt = MaxInt::of(0);
        const NONE: MaxInt = MaxInt::NONE;
        let sub = |index: usize| {
            self.subs.get(index).map_or(
                Ops {
                    count: 0,
                    sat: NONE,
                    dsat: NONE,
                },
                |node| node.ops,
            )
        };
        let (x, y, z) = (sub(0), sub(1), sub(2));
        let both = x.count.saturating_add(y.count);
        let (count, sat, dsat) = match self.fragment {
            F::Just1 => (0, ZERO, NONE),
            F::Just0 => (0, NONE, ZERO),
            F::PkK => (0, ZERO, ZERO),
            F::PkH => (3, ZERO, ZERO),
            F::Older | F::After => (1, ZERO, NONE),
            F::Sha256 | F::Ripemd160 | F::Hash256 | F::Hash160 => (4, ZERO, NONE),
            F::AndV => (both, x.sat.then(y.sat), NONE),
            F::AndB => (
                both.saturating_add(1),
                x.sat.then(y.sat),
                x.dsat.then(y.dsat),
            ),
            F::OrB => (
                both.saturating_add(1),
                x.sat.then(y.dsat).or(y.sat.then(x.dsat)),
                x.dsat.then(y.dsat),
            ),
            F::OrD => (
                both.saturating_add(3),
                x.sat.or(y.sat.then(x.dsat)),
                x.dsat.then(y.dsat),
            ),
            F::OrC => (both.saturating_add(2), x.sat.or(y.sat.then(x.dsat)), NONE),
            F::OrI => (both.saturating_add(3), x.sat.or(y.sat), x.dsat.or(y.dsat)),
            F::Andor => (
                both.saturating_add(z.count).saturating_add(3),
                y.sat.then(x.sat).or(x.dsat.then(z.sat)),
                x.dsat.then(z.dsat),
            ),
            F::Multi => {
                let keys = MaxInt::of(to_u32(self.n_keys));
                (1, keys, keys)
            }
            F::MultiA => (to_u32(self.n_keys).saturating_add(1), ZERO, ZERO),
            F::WrapS | F::WrapC | F::WrapN => (x.count.saturating_add(1), x.sat, x.dsat),
            F::WrapA => (x.count.saturating_add(2), x.sat, x.dsat),
            F::WrapD => (x.count.saturating_add(3), x.sat, ZERO),
            F::WrapJ => (x.count.saturating_add(4), x.sat, ZERO),
            F::WrapV => (
                x.count.saturating_add(u32::from(self.first_is_expensive())),
                x.sat,
                NONE,
            ),
            F::Thresh => {
                let count = self.subs.iter().fold(0u32, |count, sub| {
                    count.saturating_add(sub.ops.count).saturating_add(1)
                });
                let pairs = self.subs.iter().map(|sub| (sub.ops.sat, sub.ops.dsat));
                let table = thresh_table(pairs, self.k, ZERO, ZERO);
                let (sat, dsat) = self.threshold_and_none(&table, NONE);
                (count, sat, dsat)
            }
        };
        Ops { count, sat, dsat }
    }

    /// `CalcStackSize` (`core:src/script/miniscript.h:1078-1191`).
    pub(crate) fn stack_size(&self) -> StackSize {
        use Fragment as F;
        type S = SatInfo;
        let sub = |index: usize| {
            self.subs.get(index).map_or(
                StackSize {
                    sat: S::NONE,
                    dsat: S::NONE,
                },
                |node| node.ss,
            )
        };
        let (x, y, z) = (sub(0), sub(1), sub(2));
        let (sat, dsat) = match self.fragment {
            F::Just0 => (S::NONE, S::PUSH),
            F::Just1 => (S::PUSH, S::NONE),
            F::Older | F::After => (S::PUSH.then(S::NOP), S::NONE),
            F::PkK => (S::PUSH, S::PUSH),
            F::PkH => {
                let both = S::all(&[S::OP_DUP, S::HASH, S::PUSH, S::OP_EQUALVERIFY]);
                (both, both)
            }
            F::Sha256 | F::Ripemd160 | F::Hash256 | F::Hash160 => {
                let sat = S::all(&[
                    S::OP_SIZE,
                    S::PUSH,
                    S::OP_EQUALVERIFY,
                    S::HASH,
                    S::PUSH,
                    S::OP_EQUAL,
                ]);
                (sat, S::NONE)
            }
            F::Andor => {
                let not_x = x.dsat.then(S::IF);
                (
                    x.sat.then(S::IF).then(y.sat).or(not_x.then(z.sat)),
                    not_x.then(z.dsat),
                )
            }
            F::AndV => (x.sat.then(y.sat), S::NONE),
            F::AndB => (
                x.sat.then(y.sat).then(S::BINARY_OP),
                x.dsat.then(y.dsat).then(S::BINARY_OP),
            ),
            F::OrB => (
                x.sat.then(y.dsat).or(x.dsat.then(y.sat)).then(S::BINARY_OP),
                x.dsat.then(y.dsat).then(S::BINARY_OP),
            ),
            F::OrC => (
                x.sat.then(S::IF).or(x.dsat.then(S::IF).then(y.sat)),
                S::NONE,
            ),
            F::OrD => {
                let not_x = x.dsat.then(S::OP_IFDUP_ZERO).then(S::IF);
                (
                    x.sat
                        .then(S::OP_IFDUP_NONZERO)
                        .then(S::IF)
                        .or(not_x.then(y.sat)),
                    not_x.then(y.dsat),
                )
            }
            F::OrI => (S::IF.then(x.sat.or(y.sat)), S::IF.then(x.dsat.or(y.dsat))),
            // It begins with a 0 and k signatures, has n + k + 3 elements after the pushes of the n keys, of k and of n,
            // and ends with one.
            F::Multi => {
                let k = i32::try_from(self.k).unwrap_or(i32::MAX);
                let exec = k.saturating_add(to_i32(self.n_keys)).saturating_add(2);
                (S::of(k, exec), S::of(k, exec))
            }
            // It begins with n signatures, has one more after the first key, and ends with one.
            F::MultiA => {
                let keys = to_i32(self.n_keys);
                let both = S::of(keys.saturating_sub(1), keys);
                (both, both)
            }
            F::WrapA | F::WrapN | F::WrapS => (x.sat, x.dsat),
            F::WrapC => (x.sat.then(S::OP_CHECKSIG), x.dsat.then(S::OP_CHECKSIG)),
            F::WrapD => {
                let start = S::OP_DUP.then(S::IF);
                (start.then(x.sat), start)
            }
            F::WrapV => (x.sat.then(S::OP_VERIFY), S::NONE),
            F::WrapJ => {
                let start = S::all(&[S::OP_SIZE, S::OP_0NOTEQUAL, S::IF]);
                (start.then(x.sat), start)
            }
            F::Thresh => {
                let pairs = self.subs.iter().map(|sub| (sub.ss.sat, sub.ss.dsat));
                let table = thresh_table(pairs, self.k, S::EMPTY, S::BINARY_OP);
                let (sat, dsat) = self.threshold_and_none(&table, S::NONE);
                let end = |ways: S| ways.then(S::PUSH).then(S::OP_EQUAL);
                (end(sat), end(dsat))
            }
        };
        StackSize { sat, dsat }
    }

    /// `CalcWitnessSize` (`core:src/script/miniscript.h:1193-1244`).
    pub(crate) fn witness_size(&self) -> WitnessSize {
        use Fragment as F;
        const ZERO: MaxInt = MaxInt::of(0);
        const ONE: MaxInt = MaxInt::of(1);
        const NONE: MaxInt = MaxInt::NONE;
        let (signature, key) = match self.context {
            MiniscriptContext::Tapscript => (1 + 65, 1 + 32),
            MiniscriptContext::P2wsh => (1 + 72, 1 + 33),
        };
        let sub = |index: usize| {
            self.subs.get(index).map_or(
                WitnessSize {
                    sat: NONE,
                    dsat: NONE,
                },
                |node| node.ws,
            )
        };
        let (x, y, z) = (sub(0), sub(1), sub(2));
        let (sat, dsat) = match self.fragment {
            F::Just0 => (NONE, ZERO),
            F::Just1 | F::Older | F::After => (ZERO, NONE),
            F::PkK => (MaxInt::of(signature), ONE),
            F::PkH => (MaxInt::of(signature + key), MaxInt::of(1 + key)),
            F::Sha256 | F::Ripemd160 | F::Hash256 | F::Hash160 => (MaxInt::of(1 + 32), NONE),
            F::Andor => (
                x.sat.then(y.sat).or(x.dsat.then(z.sat)),
                x.dsat.then(z.dsat),
            ),
            F::AndV => (x.sat.then(y.sat), NONE),
            F::AndB => (x.sat.then(y.sat), x.dsat.then(y.dsat)),
            F::OrB => (
                x.dsat.then(y.sat).or(x.sat.then(y.dsat)),
                x.dsat.then(y.dsat),
            ),
            F::OrC => (x.sat.or(x.dsat.then(y.sat)), NONE),
            F::OrD => (x.sat.or(x.dsat.then(y.sat)), x.dsat.then(y.dsat)),
            F::OrI => {
                let two = MaxInt::of(2);
                (
                    x.sat.then(two).or(y.sat.then(ONE)),
                    x.dsat.then(two).or(y.dsat.then(ONE)),
                )
            }
            F::Multi => {
                let signatures = self.k.saturating_mul(signature);
                (
                    MaxInt::of(signatures.saturating_add(1)),
                    MaxInt::of(self.k.saturating_add(1)),
                )
            }
            F::MultiA => {
                let keys = to_u32(self.n_keys);
                let signatures = self.k.saturating_mul(signature);
                let empty = keys.saturating_sub(self.k);
                (
                    MaxInt::of(signatures.saturating_add(empty)),
                    MaxInt::of(keys),
                )
            }
            F::WrapA | F::WrapN | F::WrapS | F::WrapC => (x.sat, x.dsat),
            F::WrapD => (MaxInt::of(2).then(x.sat), ONE),
            F::WrapV => (x.sat, NONE),
            F::WrapJ => (x.sat, ONE),
            F::Thresh => {
                let pairs = self.subs.iter().map(|sub| (sub.ws.sat, sub.ws.dsat));
                let table = thresh_table(pairs, self.k, ZERO, ZERO);
                self.threshold_and_none(&table, NONE)
            }
        };
        WitnessSize { sat, dsat }
    }

    /// Whether the first subexpression has the property `x`.
    fn first_is_expensive(&self) -> bool {
        let first = self.subs.first().map_or(Type::NONE, |sub| sub.typ);
        first.has(mst!("x"))
    }

    /// `CalcScriptLen` and `ComputeScriptLen` (`core:src/script/miniscript.h:617-626`, `core:src/script/miniscript.cpp:264-296`).
    pub(crate) fn script_len(&self) -> usize {
        use Fragment as F;
        let subs = self
            .subs
            .iter()
            .fold(0usize, |size, sub| size.saturating_add(sub.scriptlen));
        let k = usize::try_from(self.k).unwrap_or(usize::MAX);
        let own = match self.fragment {
            F::Just1 | F::Just0 => 1,
            F::PkK if self.context.is_tapscript() => 33,
            F::PkK => 34,
            F::PkH => 3 + 21,
            F::Older | F::After => number_size(k).saturating_add(1),
            F::Hash256 | F::Sha256 => 4 + 2 + 33,
            F::Hash160 | F::Ripemd160 => 4 + 2 + 21,
            F::Multi => self
                .n_keys
                .saturating_mul(34)
                .saturating_add(number_size(self.n_keys))
                .saturating_add(number_size(k))
                .saturating_add(1),
            F::MultiA => self
                .n_keys
                .saturating_mul(1 + 32 + 1)
                .saturating_add(number_size(k))
                .saturating_add(1),
            F::AndV => 0,
            F::WrapV => usize::from(self.first_is_expensive()),
            F::WrapS | F::WrapC | F::WrapN | F::AndB | F::OrB => 1,
            F::WrapA | F::OrC => 2,
            F::WrapD | F::OrD | F::OrI | F::Andor => 3,
            F::WrapJ => 4,
            F::Thresh => self.subs.len().saturating_add(number_size(k)),
        };
        subs.saturating_add(own)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semiring() {
        let some = [
            SatInfo::NONE,
            SatInfo::EMPTY,
            SatInfo::PUSH,
            SatInfo::IF,
            SatInfo::OP_EQUALVERIFY,
            SatInfo::of(-3, 4),
        ];
        for a in some {
            assert!(a.or(SatInfo::NONE) == a && SatInfo::NONE.or(a) == a);
            assert!(a.then(SatInfo::EMPTY) == a && SatInfo::EMPTY.then(a) == a);
            assert!(a.then(SatInfo::NONE) == SatInfo::NONE);
            for b in some {
                assert!(a.or(b) == b.or(a));
                for c in some {
                    assert!(a.then(b).then(c) == a.then(b.then(c)));
                    assert!(a.then(b.or(c)) == a.then(b).or(a.then(c)));
                }
            }
        }
        // `OP_1 OP_DROP` and `OP_DROP OP_1` (`core:src/script/miniscript.h:438-439`).
        let drop = SatInfo::OP_VERIFY;
        assert_eq!(SatInfo::PUSH.then(drop).exec(), Some(1));
        assert_eq!(drop.then(SatInfo::PUSH).exec(), Some(0));
    }

    #[test]
    fn most() {
        let (one, two) = (MaxInt::of(1), MaxInt::of(2));
        assert_eq!(one.or(two).value(), Some(2));
        assert_eq!(one.then(two).value(), Some(3));
        assert_eq!(one.or(MaxInt::NONE).value(), Some(1));
        assert_eq!(MaxInt::NONE.or(two).value(), Some(2));
        assert_eq!(one.then(MaxInt::NONE).value(), None);
        assert_eq!(MaxInt::of(u32::MAX).then(two).value(), Some(u32::MAX));
    }

    #[test]
    fn numbers() {
        for (n, size) in [
            (0, 1),
            (1, 1),
            (16, 1),
            (17, 2),
            (127, 2),
            (128, 3),
            (0x7fff, 3),
            (0x8000, 4),
            (0x7f_ffff, 4),
            (0x80_0000, 5),
            (0x7fff_ffff, 5),
        ] {
            assert_eq!(number_size(n), size, "{n}");
        }
    }
}
