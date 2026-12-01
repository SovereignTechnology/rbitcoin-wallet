//! Where miniscript goes. Nothing of it is built.
//!
//! Core hands to miniscript what is none of the functions before it, in every context (`core:src/script/descriptor.cpp:2714-2786`),
//! and a script in `wsh()` or `tr()` that is none of the known ones (`:2928-2941`). Here [`parse`] and [`infer`] stand in for
//! both. They say that the expression or script cannot be miniscript, for which Core goes on, or that it might be, for which
//! this build has no answer.
//!
//! What a port of `core:src/script/miniscript.h` puts here:
//!
//! * `KeyParser` (`core:src/script/descriptor.cpp:2267-2371`). A key's text is read by the parser's `pub_key`, in the context
//!   of the script. `KeyCompare` derives keys at position 0 with the provider that was filled while parsing.
//! * The two branches. A key's error comes before everything else (`core:src/script/descriptor.cpp:2719-2722`), and a
//!   miniscript at the top or in `sh()` has an error text of its own (`core:src/script/descriptor.cpp:2724-2727`).
//! * A `Kind` with the parsed miniscript (`core:src/script/descriptor.cpp:1708-1788`), which has its own text, sizes and
//!   warnings. Its compatibility text has the keys as they were written and not with `'`
//!   (`core:src/script/descriptor.cpp:1693-1698`), so the database id of a descriptor depends on it. Its scripts add the
//!   public keys of a tapscript under the hash of their 32 bytes (`core:src/script/descriptor.cpp:1714-1726`).

use rbw_keys::Script;

use crate::descriptor::Node;
use crate::parse::{Context, ParseError};

/// The text of [`ParseError::Miniscript`] and [`MiniscriptNotBuilt`]. It is not Core's.
pub(crate) const NOT_BUILT: &str = "Miniscript is not supported by this build";

/// A script that Core would hand to miniscript, which is not built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MiniscriptNotBuilt;

impl std::fmt::Display for MiniscriptNotBuilt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(NOT_BUILT)
    }
}

impl std::error::Error for MiniscriptNotBuilt {}

/// The wrappers (`core:src/script/miniscript.h:1935-1972`).
const WRAPPERS: &str = "ascdjnvutl";

/// The fragments that are read whole by `Expr` and `Func`, so that nothing can follow them
/// (`core:src/script/miniscript.h:1983-2036`).
const CLOSED_FRAGMENTS: [&str; 10] = [
    "pk(",
    "pkh(",
    "pk_k(",
    "pk_h(",
    "sha256(",
    "ripemd160(",
    "hash256(",
    "hash160(",
    "after(",
    "older(",
];

/// The others (`core:src/script/miniscript.h:2041-2090`), but for `multi()` and `multi_a()`.
const OPEN_FRAGMENTS: [&str; 9] = [
    "thresh(", "andor(", "and_n(", "and_b(", "and_v(", "or_b(", "or_c(", "or_d(", "or_i(",
];

/// Whether Core's parser of miniscript would get as far as a fragment, and so perhaps to a key or to a whole miniscript
/// (`core:src/script/miniscript.h:1920-2091`). When it would not, it answers nothing and has had no effect.
fn may_be_miniscript(text: &str, context: Context) -> bool {
    // Lowercase letters before a colon, at least one character, the first of any kind.
    let wrapped = text.split_once(':').filter(|(wrappers, _)| {
        !wrappers.is_empty() && wrappers.chars().skip(1).all(|c| c.is_ascii_lowercase())
    });
    let fragment = match wrapped {
        Some((wrappers, fragment)) => {
            if !wrappers.chars().all(|c| WRAPPERS.contains(c)) || wrappers.contains("vv") {
                return false;
            }
            fragment
        }
        None => text,
    };
    fragment == "0"
        || fragment == "1"
        || (fragment.ends_with(')') && CLOSED_FRAGMENTS.iter().any(|name| fragment.starts_with(name)))
        || OPEN_FRAGMENTS.iter().any(|name| fragment.starts_with(name))
        // One of the two in each context (`core:src/script/miniscript.h:1880-1881`, `core:src/script/descriptor.cpp:2716`).
        || fragment.starts_with(if context == Context::P2wsh {
            "multi("
        } else {
            "multi_a("
        })
}

/// The miniscript branch of `ParseScript` (`core:src/script/descriptor.cpp:2714-2786`): `None` for a text that is no
/// miniscript.
pub(crate) fn parse(text: &str, context: Context) -> Result<Option<Vec<Node>>, ParseError> {
    if may_be_miniscript(text, context) {
        Err(ParseError::Miniscript)
    } else {
        Ok(None)
    }
}

/// The miniscript branch of `InferScript` (`core:src/script/descriptor.cpp:2928-2941`). Whether a script is a miniscript is
/// only known by reading it as one, so there is no answer.
pub(crate) fn infer(
    _script: &Script,
    _context: Context,
) -> Result<Option<Node>, MiniscriptNotBuilt> {
    Err(MiniscriptNotBuilt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_may_be_miniscript() {
        for text in [
            "0",
            "1",
            "l:0",
            "and_v(v:pk(a),older(1))",
            "v:pk(a)",
            "asc:pk_k(a)",
            "pk_h(a)",
            "thresh(",
            "or_d(pk(a),)x",
            "tvu:andor(a,b,c)",
            "sha256()",
        ] {
            for context in [Context::Top, Context::P2wsh, Context::P2tr] {
                assert!(may_be_miniscript(text, context), "{text}");
            }
        }
        for text in [
            "",
            "00",
            "0x",
            "l:01",
            "x:0",
            "vv:pk(a)",
            "avv:pk(a)",
            ":0",
            "A:0",
            "aA:0",
            "pk(a)x",
            "pk_k(a",
            "v:older(1)2",
            "musig(a,b)",
            "and_v",
            "foo(a)",
            "a:",
            "sortedmulti(1,a)x",
        ] {
            for context in [Context::Top, Context::P2wsh, Context::P2tr] {
                assert!(!may_be_miniscript(text, context), "{text}");
            }
        }
        for (context, multi, multi_a) in [
            (Context::Top, false, true),
            (Context::P2sh, false, true),
            (Context::P2wsh, true, false),
            (Context::P2tr, false, true),
        ] {
            assert_eq!(may_be_miniscript("multi(1,a)x", context), multi);
            assert_eq!(may_be_miniscript("v:multi_a(1,a)", context), multi_a);
        }
    }
}
