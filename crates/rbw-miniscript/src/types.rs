//! The type system: `Type`, `SanitizeType` and `ComputeType` (`core:src/script/miniscript.h:39-191`,
//! `core:src/script/miniscript.cpp:19-262`).

use rbw_keys::script::{MAX_PUBKEYS_PER_MULTI_A, MAX_PUBKEYS_PER_MULTISIG};

use crate::context::MiniscriptContext;
use crate::node::Fragment;

/// `SEQUENCE_LOCKTIME_TYPE_FLAG` (`core:src/primitives/transaction.h:100`).
pub const SEQUENCE_LOCKTIME_TYPE_FLAG: u32 = 1 << 22;

/// `LOCKTIME_THRESHOLD` (`core:src/script/script.h:48`).
pub const LOCKTIME_THRESHOLD: u32 = 500_000_000;

/// The properties of an expression: `Type` (`core:src/script/miniscript.h:130-158`, described at `:39-129`). Each is a letter.
///
/// * `B`, `V`, `K` and `W` are the basic types. An expression that has none is badly typed.
/// * `z`, `o`, `n`, `d` and `u` are about correctness: no argument, one argument, nonzero, dissatisfiable, unit.
/// * `e`, `f`, `s` and `m` are about malleability: expression, forced, safe, nonmalleable.
/// * `x` is said of a script whose last opcode has no `VERIFY` form.
/// * `g`, `h`, `i` and `j` are the kinds of timelocks in it, and `k` says that no two of them exclude each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Type(u32);

impl Type {
    /// No property.
    pub const NONE: Self = Self(0);

    /// The operator `""_mst` (`core:src/script/miniscript.h:160-191`). `None` for a letter that is no property.
    pub const fn from_letters(letters: &str) -> Option<Self> {
        let mut rest = letters.as_bytes();
        let mut bits = 0u32;
        while let [letter, after @ ..] = rest {
            bits |= match *letter {
                b'B' => 1,
                b'V' => 1 << 1,
                b'K' => 1 << 2,
                b'W' => 1 << 3,
                b'z' => 1 << 4,
                b'o' => 1 << 5,
                b'n' => 1 << 6,
                b'd' => 1 << 7,
                b'u' => 1 << 8,
                b'e' => 1 << 9,
                b'f' => 1 << 10,
                b's' => 1 << 11,
                b'm' => 1 << 12,
                b'x' => 1 << 13,
                b'g' => 1 << 14,
                b'h' => 1 << 15,
                b'i' => 1 << 16,
                b'j' => 1 << 17,
                b'k' => 1 << 18,
                _ => return None,
            };
            rest = after;
        }
        Some(Self(bits))
    }

    /// `operator<<` (`core:src/script/miniscript.h:147-148`): whether all properties of `other` are here.
    #[must_use]
    pub const fn has(self, other: Self) -> bool {
        other.0 & !self.0 == 0
    }

    /// `operator|` (`core:src/script/miniscript.h:141-142`): the properties of either.
    #[must_use]
    pub const fn or(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// `operator&` (`core:src/script/miniscript.h:144-145`): the properties of both.
    #[must_use]
    pub const fn and(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// `If` (`core:src/script/miniscript.h:156-157`): this, or no property.
    #[must_use]
    pub const fn when(self, condition: bool) -> Self {
        if condition { self } else { Self::NONE }
    }
}

impl std::ops::BitOr for Type {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        self.or(other)
    }
}

impl std::ops::BitAnd for Type {
    type Output = Self;

    fn bitand(self, other: Self) -> Self {
        self.and(other)
    }
}

/// A [`Type`] by its letters, which are checked when this is compiled.
macro_rules! mst {
    ($letters:literal) => {
        const {
            match $crate::types::Type::from_letters($letters) {
                Some(letters) => letters,
                None => panic!("not a property"),
            }
        }
    };
}
pub(crate) use mst;

/// `SanitizeType` (`core:src/script/miniscript.cpp:19-37`). `None` where Core's checks fail, which no expression does.
pub(crate) fn sanitize_type(e: Type) -> Option<Type> {
    let basic = [mst!("K"), mst!("V"), mst!("B"), mst!("W")];
    match basic.into_iter().filter(|basic| e.has(*basic)).count() {
        0 => return Some(Type::NONE),
        1 => {}
        _ => return None,
    }
    let conflict = |a: Type, b: Type| e.has(a) && e.has(b);
    let implies = |a: Type, b: Type| !e.has(a) || e.has(b);
    let good = !conflict(mst!("z"), mst!("o"))
        && !conflict(mst!("n"), mst!("z"))
        && !conflict(mst!("n"), mst!("W"))
        && !conflict(mst!("V"), mst!("d"))
        && implies(mst!("K"), mst!("u"))
        && !conflict(mst!("V"), mst!("u"))
        && !conflict(mst!("e"), mst!("f"))
        && implies(mst!("e"), mst!("d"))
        && !conflict(mst!("V"), mst!("e"))
        && !conflict(mst!("d"), mst!("f"))
        && implies(mst!("V"), mst!("f"))
        && implies(mst!("K"), mst!("s"))
        && implies(mst!("z"), mst!("m"));
    good.then_some(e)
}

/// What an expression is made of, as `ComputeType` takes it.
pub(crate) struct Parts<'a> {
    pub(crate) fragment: Fragment,
    pub(crate) context: MiniscriptContext,
    pub(crate) k: u32,
    pub(crate) data_size: usize,
    pub(crate) n_keys: usize,
    /// The types of the subexpressions.
    pub(crate) subs: &'a [Type],
}

impl Parts<'_> {
    /// The checks of `ComputeType` (`core:src/script/miniscript.cpp:41-83`).
    fn are_good(&self) -> bool {
        use Fragment as F;
        let n_subs = self.subs.len();
        let threshold = usize::try_from(self.k).unwrap_or(usize::MAX);
        let data_size = match self.fragment {
            F::Sha256 | F::Hash256 => 32,
            F::Ripemd160 | F::Hash160 => 20,
            _ => 0,
        };
        let k = match self.fragment {
            F::Older | F::After => (1..0x8000_0000).contains(&self.k),
            F::Multi | F::MultiA => threshold >= 1 && threshold <= self.n_keys,
            F::Thresh => threshold >= 1 && threshold <= n_subs,
            _ => self.k == 0,
        };
        let subs = match self.fragment {
            F::AndV | F::AndB | F::OrB | F::OrC | F::OrI | F::OrD => n_subs == 2,
            F::Andor => n_subs == 3,
            F::WrapA | F::WrapS | F::WrapC | F::WrapD | F::WrapV | F::WrapJ | F::WrapN => {
                n_subs == 1
            }
            F::Thresh => true,
            _ => n_subs == 0,
        };
        let most_multi = usize::try_from(MAX_PUBKEYS_PER_MULTISIG).unwrap_or(0);
        let keys = match self.fragment {
            F::PkK | F::PkH => self.n_keys == 1,
            F::Multi => {
                (1..=most_multi).contains(&self.n_keys) && self.context == MiniscriptContext::P2wsh
            }
            F::MultiA => {
                (1..=MAX_PUBKEYS_PER_MULTI_A).contains(&self.n_keys)
                    && self.context == MiniscriptContext::Tapscript
            }
            _ => self.n_keys == 0,
        };
        self.data_size == data_size && k && subs && keys
    }
}

/// Whether the timelocks of two expressions that are satisfied together exclude each other: `g_x*h_y + h_x*g_y + i_x*j_y +
/// j_x*i_y` (`core:src/script/miniscript.cpp:153-156`).
fn timelocks_mix(x: Type, y: Type) -> bool {
    (x.has(mst!("g")) && y.has(mst!("h")))
        || (x.has(mst!("h")) && y.has(mst!("g")))
        || (x.has(mst!("i")) && y.has(mst!("j")))
        || (x.has(mst!("j")) && y.has(mst!("i")))
}

/// `ComputeType` (`core:src/script/miniscript.cpp:39-262`). `None` where Core's checks of the parts fail. Core does not come to
/// them, as its parsers check the same before.
pub(crate) fn compute_type(parts: &Parts<'_>) -> Option<Type> {
    use Fragment as F;
    if !parts.are_good() {
        return None;
    }
    let sub = |index: usize| parts.subs.get(index).copied().unwrap_or(Type::NONE);
    let (x, y, z) = (sub(0), sub(1), sub(2));
    let timelocks = mst!("ghijk");
    let any_timelock = mst!("ghij");
    Some(match parts.fragment {
        F::PkK => mst!("Konudemsxk"),
        F::PkH => mst!("Knudemsxk"),
        F::Older => {
            let time = parts.k & SEQUENCE_LOCKTIME_TYPE_FLAG != 0;
            mst!("g").when(time) | mst!("h").when(!time) | mst!("Bzfmxk")
        }
        F::After => {
            let time = parts.k >= LOCKTIME_THRESHOLD;
            mst!("i").when(time) | mst!("j").when(!time) | mst!("Bzfmxk")
        }
        F::Sha256 | F::Ripemd160 | F::Hash256 | F::Hash160 => mst!("Bonudmk"),
        F::Just1 => mst!("Bzufmxk"),
        F::Just0 => mst!("Bzudemsxk"),
        F::WrapA => {
            mst!("W").when(x.has(mst!("B"))) | (x & timelocks) | (x & mst!("udfems")) | mst!("x")
        }
        F::WrapS => mst!("W").when(x.has(mst!("Bo"))) | (x & timelocks) | (x & mst!("udfemsx")),
        F::WrapC => {
            mst!("B").when(x.has(mst!("K"))) | (x & timelocks) | (x & mst!("ondfem")) | mst!("us")
        }
        F::WrapD => {
            mst!("B").when(x.has(mst!("Vz")))
                | mst!("o").when(x.has(mst!("z")))
                | mst!("e").when(x.has(mst!("f")))
                | (x & timelocks)
                | (x & mst!("ms"))
                // `d:` is `u` in tapscript only: elsewhere MINIMALIF is a rule of policy.
                | mst!("u").when(parts.context == MiniscriptContext::Tapscript)
                | mst!("ndx")
        }
        F::WrapV => {
            mst!("V").when(x.has(mst!("B"))) | (x & timelocks) | (x & mst!("zonms")) | mst!("fx")
        }
        F::WrapJ => {
            mst!("B").when(x.has(mst!("Bn")))
                | mst!("e").when(x.has(mst!("f")))
                | (x & timelocks)
                | (x & mst!("oums"))
                | mst!("ndx")
        }
        F::WrapN => (x & timelocks) | (x & mst!("Bzondfems")) | mst!("ux"),
        F::AndV => {
            (y & mst!("KVB")).when(x.has(mst!("V")))
                | (x & mst!("n"))
                | (y & mst!("n")).when(x.has(mst!("z")))
                | ((x | y) & mst!("o")).when((x | y).has(mst!("z")))
                | (x & y & mst!("mz"))
                | ((x | y) & mst!("s"))
                | mst!("f").when(y.has(mst!("f")) || x.has(mst!("s")))
                | (y & mst!("ux"))
                | ((x | y) & any_timelock)
                | mst!("k").when((x & y).has(mst!("k")) && !timelocks_mix(x, y))
        }
        F::AndB => {
            (x & mst!("B")).when(y.has(mst!("W")))
                | ((x | y) & mst!("o")).when((x | y).has(mst!("z")))
                | (x & mst!("n"))
                | (y & mst!("n")).when(x.has(mst!("z")))
                | (x & y & mst!("e")).when((x & y).has(mst!("s")))
                | (x & y & mst!("dzm"))
                | mst!("f").when((x & y).has(mst!("f")) || x.has(mst!("sf")) || y.has(mst!("sf")))
                | ((x | y) & mst!("s"))
                | mst!("ux")
                | ((x | y) & any_timelock)
                | mst!("k").when((x & y).has(mst!("k")) && !timelocks_mix(x, y))
        }
        F::OrB => {
            mst!("B").when(x.has(mst!("Bd")) && y.has(mst!("Wd")))
                | ((x | y) & mst!("o")).when((x | y).has(mst!("z")))
                | (x & y & mst!("m")).when((x | y).has(mst!("s")) && (x & y).has(mst!("e")))
                | (x & y & mst!("zse"))
                | mst!("dux")
                | ((x | y) & any_timelock)
                | (x & y & mst!("k"))
        }
        F::OrD => {
            (y & mst!("B")).when(x.has(mst!("Bdu")))
                | (x & mst!("o")).when(y.has(mst!("z")))
                | (x & y & mst!("m")).when(x.has(mst!("e")) && (x | y).has(mst!("s")))
                | (x & y & mst!("zs"))
                | (y & mst!("ufde"))
                | mst!("x")
                | ((x | y) & any_timelock)
                | (x & y & mst!("k"))
        }
        F::OrC => {
            (y & mst!("V")).when(x.has(mst!("Bdu")))
                | (x & mst!("o")).when(y.has(mst!("z")))
                | (x & y & mst!("m")).when(x.has(mst!("e")) && (x | y).has(mst!("s")))
                | (x & y & mst!("zs"))
                | mst!("fx")
                | ((x | y) & any_timelock)
                | (x & y & mst!("k"))
        }
        F::OrI => {
            (x & y & mst!("VBKufs"))
                | mst!("o").when((x & y).has(mst!("z")))
                | ((x | y) & mst!("e")).when((x | y).has(mst!("f")))
                | (x & y & mst!("m")).when((x | y).has(mst!("s")))
                | ((x | y) & mst!("d"))
                | mst!("x")
                | ((x | y) & any_timelock)
                | (x & y & mst!("k"))
        }
        F::Andor => {
            (y & z & mst!("BKV")).when(x.has(mst!("Bdu")))
                | (x & y & z & mst!("z"))
                | ((x | (y & z)) & mst!("o")).when((x | (y & z)).has(mst!("z")))
                | (y & z & mst!("u"))
                | (z & mst!("f")).when(x.has(mst!("s")) || y.has(mst!("f")))
                | (z & mst!("d"))
                | (z & mst!("e")).when(x.has(mst!("s")) || y.has(mst!("f")))
                | (x & y & z & mst!("m")).when(x.has(mst!("e")) && (x | y | z).has(mst!("s")))
                | (z & (x | y) & mst!("s"))
                | mst!("x")
                | ((x | y | z) & any_timelock)
                | mst!("k").when((x & y & z).has(mst!("k")) && !timelocks_mix(x, y))
        }
        F::Multi => mst!("Bnudemsk"),
        F::MultiA => mst!("Budemsk"),
        F::Thresh => thresh_type(parts),
    })
}

/// `thresh` (`core:src/script/miniscript.cpp:229-259`).
fn thresh_type(parts: &Parts<'_>) -> Type {
    let mut all_e = true;
    let mut all_m = true;
    let mut args = 0usize;
    let mut num_s = 0usize;
    let mut locks = mst!("k");
    for (index, sub) in parts.subs.iter().copied().enumerate() {
        let required = if index == 0 { mst!("Bdu") } else { mst!("Wdu") };
        if !sub.has(required) {
            return Type::NONE;
        }
        all_e &= sub.has(mst!("e"));
        all_m &= sub.has(mst!("m"));
        num_s = num_s.saturating_add(usize::from(sub.has(mst!("s"))));
        args = args.saturating_add(if sub.has(mst!("z")) {
            0
        } else if sub.has(mst!("o")) {
            1
        } else {
            2
        });
        // With a threshold above 1, two children with different kinds of timelocks may both be satisfied.
        let mixed = parts.k > 1 && timelocks_mix(locks, sub);
        locks =
            ((locks | sub) & mst!("ghij")) | mst!("k").when((locks & sub).has(mst!("k")) && !mixed);
    }
    let n_subs = parts.subs.len();
    let others = n_subs.saturating_sub(usize::try_from(parts.k).unwrap_or(usize::MAX));
    mst!("Bdu")
        | mst!("z").when(args == 0)
        | mst!("o").when(args == 1)
        | mst!("e").when(all_e && num_s == n_subs)
        | mst!("m").when(all_e && all_m && num_s >= others)
        | mst!("s").when(num_s > others)
        | locks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn letters() {
        let all = "BVKWzondufesmxghijk";
        assert_eq!(Type::from_letters("").unwrap(), Type::NONE);
        let mut seen = Type::NONE;
        for letter in all.chars() {
            let one = Type::from_letters(&letter.to_string()).unwrap();
            assert!(!seen.has(one));
            seen = seen | one;
        }
        assert_eq!(seen, Type::from_letters(all).unwrap());
        for bad in ["b", "Bq", "B ", "\u{e9}"] {
            assert_eq!(Type::from_letters(bad), None);
        }
    }

    #[test]
    fn operators() {
        let (a, b) = (mst!("Bzu"), mst!("Bo"));
        assert_eq!(a | b, mst!("Bzuo"));
        assert_eq!(a & b, mst!("B"));
        assert!(a.has(mst!("zB")) && a.has(Type::NONE) && !a.has(b));
        assert_eq!(a.when(false), Type::NONE);
        assert_eq!(a.when(true), a);
    }

    #[test]
    fn what_is_sane() {
        for good in ["Bzm", "Ko", "Konudemsxk", "Wdu", "Vfm"] {
            let letters = Type::from_letters(good).unwrap();
            let expected = (good != "Ko").then_some(letters);
            assert_eq!(sanitize_type(letters), expected, "{good}");
        }
        // Without a basic type nothing else counts.
        assert_eq!(sanitize_type(mst!("zondef")), Some(Type::NONE));
        for bad in [
            "BV", "Bzom", "Bnzm", "Wn", "Vfd", "Ks", "Ku", "Vfu", "Bef", "Be", "Vfe", "Bdf", "V",
            "Bz",
        ] {
            assert_eq!(
                sanitize_type(Type::from_letters(bad).unwrap()),
                None,
                "{bad}"
            );
        }
    }
}
