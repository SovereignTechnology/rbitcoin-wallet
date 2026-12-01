//! The flags of script verification: `script_verify_flags` (`core:src/script/verify_flags.h`,
//! `core:src/script/interpreter.h:50-160`), their names, and the sets that policy uses (`core:src/policy/policy.h:104-134`).

use std::fmt;
use std::ops::{BitAnd, BitOr, Not};

/// A set of flags, `script_verify_flags`: 64 bits, of which [`VerifyFlags::BITS`] have a meaning. `!` turns every bit
/// around, the ones without a meaning too, as Core's `~` does.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct VerifyFlags(u64);

macro_rules! flags {
    ($($(#[$doc:meta])* $name:ident = $bit:literal,)*) => {
        impl VerifyFlags {
            $($(#[$doc])* pub const $name: Self = Self(1 << $bit);)*
        }

        /// Every flag with its name, in the order of `script_verify_flag_name`.
        const FLAGS: &[(&str, VerifyFlags)] = &[$((stringify!($name), VerifyFlags::$name),)*];
    };
}

flags! {
    /// Evaluate P2SH subscripts (BIP16).
    P2SH = 0,
    /// A signature that is not strict DER or whose hash type is not defined, and a key that is neither compressed nor
    /// uncompressed, fail the script.
    STRICTENC = 1,
    /// A signature that is not strict DER fails the script (BIP66).
    DERSIG = 2,
    /// A signature that is not strict DER, or whose S is above half the group order, fails the script (BIP62 rule 5).
    LOW_S = 3,
    /// The dummy element of `OP_CHECKMULTISIG` has to be empty (BIP147).
    NULLDUMMY = 4,
    /// The scriptSig pushes only (BIP62 rule 2).
    SIGPUSHONLY = 5,
    /// Pushes and numbers are in their shortest form (BIP62 rules 3 and 4).
    MINIMALDATA = 6,
    /// `OP_NOP1` and `OP_NOP4` to `OP_NOP10` fail the script.
    DISCOURAGE_UPGRADABLE_NOPS = 7,
    /// Exactly one element is left on the stack (BIP62 rule 6). Only together with `P2SH` and `WITNESS`.
    CLEANSTACK = 8,
    /// `OP_CHECKLOCKTIMEVERIFY` (BIP65).
    CHECKLOCKTIMEVERIFY = 9,
    /// `OP_CHECKSEQUENCEVERIFY` (BIP112).
    CHECKSEQUENCEVERIFY = 10,
    /// Segregated witness (BIP141). Only together with `P2SH`.
    WITNESS = 11,
    /// A witness program of an unknown version fails the script.
    DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM = 12,
    /// The argument of `OP_IF` and `OP_NOTIF` in a witness v0 script is empty or 1.
    MINIMALIF = 13,
    /// The signatures of a failed `OP_CHECKSIG` or `OP_CHECKMULTISIG` are empty (BIP146).
    NULLFAIL = 14,
    /// Keys in a witness v0 script are compressed.
    WITNESS_PUBKEYTYPE = 15,
    /// `OP_CODESEPARATOR`, and a signature that is in the script it signs, fail a script that is not in a witness.
    CONST_SCRIPTCODE = 16,
    /// Taproot and tapscript (BIP341, BIP342).
    TAPROOT = 17,
    /// A taproot leaf of an unknown version fails the script.
    DISCOURAGE_UPGRADABLE_TAPROOT_VERSION = 18,
    /// An `OP_SUCCESS` fails the script.
    DISCOURAGE_OP_SUCCESS = 19,
    /// A key of an unknown version in a tapscript fails the script.
    DISCOURAGE_UPGRADABLE_PUBKEYTYPE = 20,
}

impl VerifyFlags {
    /// `SCRIPT_VERIFY_NONE` (`core:src/script/interpreter.h:48`).
    pub const NONE: Self = Self(0);

    /// `MAX_SCRIPT_VERIFY_FLAGS_BITS` (`core:src/script/interpreter.h:155`): how many flags there are.
    pub const BITS: u32 = 21;

    /// `MANDATORY_SCRIPT_VERIFY_FLAGS` (`core:src/policy/policy.h:104-110`).
    pub const MANDATORY: Self = Self::P2SH
        .union(Self::DERSIG)
        .union(Self::NULLDUMMY)
        .union(Self::CHECKLOCKTIMEVERIFY)
        .union(Self::CHECKSEQUENCEVERIFY)
        .union(Self::WITNESS)
        .union(Self::TAPROOT);

    /// `STANDARD_SCRIPT_VERIFY_FLAGS` (`core:src/policy/policy.h:118-131`): what the wallet verifies with after signing.
    pub const STANDARD: Self = Self::MANDATORY
        .union(Self::STRICTENC)
        .union(Self::MINIMALDATA)
        .union(Self::DISCOURAGE_UPGRADABLE_NOPS)
        .union(Self::CLEANSTACK)
        .union(Self::MINIMALIF)
        .union(Self::NULLFAIL)
        .union(Self::LOW_S)
        .union(Self::DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM)
        .union(Self::WITNESS_PUBKEYTYPE)
        .union(Self::CONST_SCRIPTCODE)
        .union(Self::DISCOURAGE_UPGRADABLE_TAPROOT_VERSION)
        .union(Self::DISCOURAGE_OP_SUCCESS)
        .union(Self::DISCOURAGE_UPGRADABLE_PUBKEYTYPE);

    /// `STANDARD_NOT_MANDATORY_VERIFY_FLAGS` (`core:src/policy/policy.h:134`).
    pub const STANDARD_NOT_MANDATORY: Self = Self(Self::STANDARD.0 & !Self::MANDATORY.0);

    /// The set with the given bits: `script_verify_flags::from_int` (`core:src/script/verify_flags.h:35`).
    pub const fn from_bits(bits: u64) -> Self {
        Self(bits)
    }

    /// The bits: `script_verify_flags::as_int` (`core:src/script/verify_flags.h:36`).
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// The flags of either set.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether at least one of the flags is in the set: `(flags & other) != 0`.
    pub const fn any(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    /// Every flag with its name without `SCRIPT_VERIFY_`, in Core's order (`ScriptFlagNamesToEnum`,
    /// `core:src/script/interpreter.cpp:2178-2206`).
    pub fn all() -> &'static [(&'static str, Self)] {
        FLAGS
    }

    /// The flag of a name.
    pub fn from_name(name: &str) -> Option<Self> {
        FLAGS
            .iter()
            .find(|(known, _)| *known == name)
            .map(|(_, flag)| *flag)
    }

    /// `GetScriptFlagNames` (`core:src/script/interpreter.cpp:2208-2225`): the names, sorted, and the bits without a name
    /// as a hexadecimal number.
    pub fn names(self) -> Vec<String> {
        let mut names: Vec<String> = FLAGS
            .iter()
            .filter(|(_, flag)| self.any(*flag))
            .map(|(name, _)| (*name).to_owned())
            .collect();
        names.sort_unstable();
        let unnamed = self.0 & !((1 << Self::BITS) - 1);
        if unnamed != 0 {
            names.push(format!("0x{unnamed:08x}"));
        }
        names
    }
}

impl BitOr for VerifyFlags {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        self.union(other)
    }
}

impl BitAnd for VerifyFlags {
    type Output = Self;

    fn bitand(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }
}

impl Not for VerifyFlags {
    type Output = Self;

    fn not(self) -> Self {
        Self(!self.0)
    }
}

impl fmt::Debug for VerifyFlags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VerifyFlags({})", self.names().join(","))
    }
}
