//! The error texts of the parser that Core's own tests do not reach, and which one comes first
//! (`core:src/script/descriptor.cpp:1866-2233`, `:2374-2796`, `:2961-3009`).

use rbw_descriptor::{FlatSigningProvider, ParseError, descriptor_checksum, parse};
use rbw_keys::key_io::encode_secret;
use rbw_keys::params::{MAIN, REGTEST};

use crate::material::{
    key, parse_all, parse_one, pub_hex, uncompressed, wif, x_only_hex, xprv, xpub,
};

fn error(text: &str) -> String {
    match parse_all(text).0 {
        Ok(_) => panic!("{text} is a descriptor"),
        Err(ParseError::Invalid(error)) => error.expose().to_owned(),
    }
}

/// The text of a letter: `K` a public key, `U` one that is not compressed, `X` an x-only one, `W` a WIF key, `V` its public
/// key, `P` an extended public key, `S` an extended private key.
fn letter(c: char) -> Option<String> {
    Some(match c {
        'K' => pub_hex(1),
        'U' => rbw_coreutil::hex_str(uncompressed(1).pub_key().as_bytes()),
        'X' => x_only_hex(1),
        'W' => wif(2),
        'V' => pub_hex(2),
        'P' => xpub(3),
        'S' => xprv(4),
        _ => return None,
    })
}

/// A descriptor with keys for its capital letters.
fn fill(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        match letter(c) {
            Some(key) => out.push_str(&key),
            None => out.push(c),
        }
    }
    out
}

/// An error text with keys for the letters after a dollar sign.
fn fill_error(text: &str) -> String {
    let mut parts = text.split('$');
    let mut out = parts.next().unwrap().to_owned();
    for part in parts {
        let c = part.chars().next().unwrap();
        out.push_str(&letter(c).unwrap());
        out.push_str(&part[1..]);
    }
    out
}

#[test]
fn texts() {
    let no_function = |text: &str| format!("'{text}' is not a valid descriptor function");
    for (text, expected) in [
        // Where a function may be.
        ("sh(addr(K))", "Can only have addr() at top level"),
        ("wsh(addr(K))", "Can only have addr() at top level"),
        ("sh(raw(00))", "Can only have raw() at top level"),
        ("tr(K,raw(00))", "Can only have raw() at top level"),
        ("sh(tr(K))", "Can only have tr at top level"),
        ("wsh(tr(K))", "Can only have tr at top level"),
        ("sh(rawtr(K))", "Can only have rawtr at top level"),
        ("tr(K,rawtr(K))", "Can only have rawtr at top level"),
        ("sh(unused(K))", "Can only have unused at top level"),
        ("tr(K,combo(K))", "Can only have combo() at top level"),
        ("tr(K,sh(pk(K)))", "Can only have sh() at top level"),
        (
            "tr(K,wsh(pk(K)))",
            "Can only have wsh() at top level or inside sh()",
        ),
        (
            "tr(K,wpkh(K))",
            "Can only have wpkh() at top level or inside sh()",
        ),
        (
            "tr(K,multi(1,K))",
            "Can only have multi/sortedmulti at top level, in sh(), or in wsh()",
        ),
        (
            "tr(K,sortedmulti(1,K))",
            "Can only have multi/sortedmulti at top level, in sh(), or in wsh()",
        ),
        (
            "multi_a(1,K)",
            "Can only have multi_a/sortedmulti_a inside tr()",
        ),
        (
            "wsh(sortedmulti_a(1,K))",
            "Can only have multi_a/sortedmulti_a inside tr()",
        ),
        // Arguments.
        ("addr(K)", "Address is not valid"),
        ("addr()", "Address is not valid"),
        ("raw()", "Raw script is not hex"),
        ("raw(0)", "Raw script is not hex"),
        ("raw(0g)", "Raw script is not hex"),
        ("raw( 00)", "Raw script is not hex"),
        ("rawtr(K,K)", "rawtr(): only one key expected."),
        ("unused(K,K)", "unused(): only one key expected"),
        // This one has no prefix.
        ("unused(X)", "Pubkey '$X' is invalid"),
        ("unused(P/<0;1>/*)", "unused(): key cannot be ranged"),
        ("wpkh()", "wpkh(): No key provided"),
        ("wpkh(/0)", "wpkh(): No key provided"),
        ("tr()", "tr(): No key provided"),
        ("rawtr()", "rawtr(): No key provided"),
        // Keys.
        ("pk(X)", "pk(): Pubkey '$X' is invalid"),
        ("wsh(pk(X))", "pk(): Pubkey '$X' is invalid"),
        ("tr(U)", "tr(): Uncompressed keys are not allowed"),
        ("wsh(pk(U))", "pk(): Uncompressed keys are not allowed"),
        ("wpkh(U)", "wpkh(): Uncompressed keys are not allowed"),
        ("pk(abc)", "pk(): key 'abc' is not valid"),
        ("pk(W/0)", "pk(): key '$W' is not valid"),
        ("pk(K/0)", "pk(): key '$K' is not valid"),
        ("pk(Pq/0)", "pk(): key '$Pq' is not valid"),
        (
            "pk(P/0 )",
            "pk(): Key path value '0 ' is not a valid uint32",
        ),
        (
            "pk(P/ 0)",
            "pk(): Key path value ' 0' is not a valid uint32",
        ),
        ("pk(P /0)", "pk(): Key '$P ' is invalid due to whitespace"),
        ("pk(P/)", "pk(): Key path value '' is not valid"),
        ("pk(P//0)", "pk(): Key path value '' is not valid"),
        (
            "pk(P/*/0)",
            "pk(): Key path value '*' is not a valid uint32",
        ),
        (
            "pk(P/0/**)",
            "pk(): Key path value '**' is not a valid uint32",
        ),
        (
            "pk(P/2147483648h)",
            "pk(): Key path value 2147483648 is out of range",
        ),
        (
            "pk(P/<0>)",
            "pk(): Multipath key path specifiers must have at least two items",
        ),
        (
            "pk(P/<0;1>/<0;1>)",
            "pk(): Multiple multipath key path specifiers found",
        ),
        (
            "pk(P/<0;0>)",
            "pk(): Duplicated key path value 0 in multipath specifier",
        ),
        (
            "pk(P/<0h;1;0'>)",
            "pk(): Duplicated key path value 2147483648 in multipath specifier",
        ),
        // Origins.
        (
            "pk(]K)",
            "pk(): Key origin start '[ character expected but not found, got ']' instead",
        ),
        (
            "pk(x]K)",
            "pk(): Key origin start '[ character expected but not found, got 'x' instead",
        ),
        (
            "pk([]K)",
            "pk(): Fingerprint is not 4 bytes (0 characters instead of 8 characters)",
        ),
        ("pk([0123456g]K)", "pk(): Fingerprint '0123456g' is not hex"),
        ("pk([01234567])", "pk(): No key provided"),
        ("pk([01234567/]K)", "pk(): Key path value '' is not valid"),
        (
            "pk([01234567/0/<0;1>]K)",
            "pk(): Key path value '<0;1>' specifies multipath in a section where multipath is not allowed",
        ),
        (
            "pk([01234567/*]K)",
            "pk(): Key path value '*' is not a valid uint32",
        ),
        (
            "pk([01234567][01234567]K)",
            "pk(): Multiple ']' characters found for a single pubkey",
        ),
        // The origin before the key, and the path before the private key is taken.
        (
            "pk([0123456]z)",
            "pk(): Fingerprint is not 4 bytes (7 characters instead of 8 characters)",
        ),
        // Multisig, in Core's order.
        ("multi()", "Multi threshold '' is not valid"),
        ("multi(,K)", "Multi threshold '' is not valid"),
        ("multi(-1,K)", "Multi threshold '-1' is not valid"),
        ("multi( 1,K)", "Multi threshold ' 1' is not valid"),
        (
            "multi(4294967296,K)",
            "Multi threshold '4294967296' is not valid",
        ),
        ("multi(1,)", "Multi: No key provided"),
        (
            "multi(0)",
            "Cannot have 0 keys in multisig; must have between 1 and 20 keys, inclusive",
        ),
        (
            "multi(0,K,K,K,K)",
            "Multisig threshold cannot be 0, must be at least 1",
        ),
        (
            "multi(5,K,K,K,K)",
            "Multisig threshold cannot be larger than the number of keys; threshold is 5 but only 4 keys specified",
        ),
        (
            "multi(4294967295,K)",
            "Multisig threshold cannot be larger than the number of keys; threshold is 4294967295 but only 1 keys specified",
        ),
        (
            "sortedmulti(1,K,K,K,K)",
            "Cannot have 4 pubkeys in bare multisig; only at most 3 pubkeys",
        ),
        (
            "sh(multi(1,U,U,U,U,U,U,U,U))",
            "P2SH script is too large, 531 bytes is larger than 520 bytes",
        ),
        (
            "wsh(multi(1,P/<0;1>,P/<0;1;2>))",
            "multi(): Multipath derivation paths have mismatched lengths",
        ),
        // Trees.
        ("tr(K}(x)", "tr: expected ',', got '}'"),
        (
            "tr(K,pk(X),pk(X))",
            "tr(): expected ')' after script expression",
        ),
        (
            "tr(K,{pk(X)})",
            "tr(): expected ',' after script expression",
        ),
        (
            "tr(K,{pk(X),pk(X),pk(X)})",
            "tr(): expected '}' after script expression",
        ),
        (
            "tr(K,pk(X)}(x)",
            "tr(): expected ')' after script expression",
        ),
        (
            "tr(P/<0;1>,pk(P/<0;1;2>))",
            "tr(): Multipath internal key mismatches multipath subscripts lengths",
        ),
        // musig().
        ("tr(musig(K}K))", "tr(): Invalid musig() expression"),
        ("tr(musig()", "tr(): Invalid musig() expression"),
        (
            "tr(K,pk(musig(K}(K)))",
            "pk(): musig(): expected ',', got '}'",
        ),
        (
            "tr(musig(musig(K,K),K))",
            "tr(): Too many ')' in musig() expression",
        ),
        (
            "tr(musig([01234567]musig(K)",
            "tr(): Invalid musig() expression",
        ),
        ("tr(musig(X,K))", "tr(): musig(): Pubkey '$X' is invalid"),
        ("tr(musig(K,))", "tr(): musig(): No key provided"),
        (
            "tr(musig(P/<0;1>,P/<0;1;2>))",
            "tr(): musig(): Multipath derivation paths have mismatched lengths",
        ),
        (
            "tr(musig(P,P)/)",
            "tr(): musig(): Key path value '' is not valid",
        ),
        (
            "tr(musig(P,P)/*/*)",
            "tr(): musig(): Key path value '*' is not a valid uint32",
        ),
        (
            "tr(musig(P,P)/<0;1h>)",
            "tr(): musig(): cannot have hardened derivation steps",
        ),
        (
            "tr([01234567]musig(P,P))",
            "tr(): key 'musig($P,$P)' is not valid",
        ),
        (
            "sh(wpkh(musig(K,K)))",
            "wpkh(): musig() is only allowed in tr() and rawtr()",
        ),
        (
            "unused(musig(K,K))",
            "musig() is only allowed in tr() and rawtr()",
        ),
        // No text at all.
        ("pk(K),", ""),
        ("pk(K))", ""),
        ("sh(pk(K),pk(K))", ""),
        ("wsh(pk(K)}(x)", ""),
        ("sh(wsh(pk(K)),)", ""),
        // Nothing that is known.
        ("sh()", "A function is needed within P2SH"),
        ("sh(wsh())", "A function is needed within P2WSH"),
        ("sh(K)", "A function is needed within P2SH"),
        ("wsh(foo(K))", "A function is needed within P2WSH"),
    ] {
        assert_eq!(error(&fill(text)), fill_error(expected), "{text}");
    }
    for text in [
        "", "K", "foo(K)", "pk", "pk(", "pk(K)x", "PK(K)", " pk(K)", "pk (K)", "wpkh(K",
    ] {
        let text = fill(text);
        assert_eq!(error(&text), no_function(&text));
    }
    // A leaf that is no function.
    assert_eq!(error(&fill("tr(K,K)")), no_function(&pub_hex(1)));
    assert_eq!(error(&fill("tr(K,)")), no_function(""));
}

#[test]
fn limits() {
    let keys = |count: usize, key: &str| vec![key.to_owned(); count].join(",");
    let hex = pub_hex(1);
    assert_eq!(
        error(&format!("wsh(multi(1,{}))", keys(21, &hex))),
        "Cannot have 21 keys in multisig; must have between 1 and 20 keys, inclusive"
    );
    parse_one(&format!("wsh(multi(20,{}))", keys(20, &hex)));
    parse_one(&format!("sh(multi(15,{}))", keys(15, &hex)));
    assert_eq!(
        error(&format!("sh(multi(15,{}))", keys(16, &hex))),
        "P2SH script is too large, 547 bytes is larger than 520 bytes"
    );
    let x = x_only_hex(1);
    assert_eq!(
        error(&format!("tr({x},multi_a(1,{}))", keys(1000, &x))),
        "Cannot have 1000 keys in multi_a; must have between 1 and 999 keys, inclusive"
    );
    let (most, _) = parse_one(&format!("tr({x},multi_a(999,{}))", keys(999, &x)));
    assert_eq!(most.key_count(), 1000);

    // The nesting of a tree.
    let nested = |depth: usize| {
        let mut text = format!("tr({x},{}pk({x})", "{".repeat(depth));
        for _ in 0..depth {
            text.push_str(&format!(",pk({x})}}"));
        }
        text + ")"
    };
    let (deep, _) = parse_one(&nested(128));
    assert_eq!(deep.key_count(), 130);
    assert_eq!(
        error(&nested(129)),
        "tr() supports at most 128 nesting levels"
    );
    // Any number of them, without any leaf.
    assert_eq!(
        error(&format!("tr({x},{}", "{".repeat(100_000))),
        format!(
            "'tr({x},{}' is not a valid descriptor function",
            "{".repeat(100_000)
        )
    );
    assert_eq!(
        error(&format!("tr({x},{})", "{".repeat(100_000))),
        "tr() supports at most 128 nesting levels"
    );
    // Other nesting does not go deeper than the contexts do.
    for (name, expected) in [
        ("sh(", "Can only have sh() at top level"),
        ("wsh(", "Can only have wsh() at top level or inside sh()"),
        ("tr(", "tr(): key"),
        ("musig(", "'musig("),
    ] {
        let text = format!("{}{}", name.repeat(10_000), ")".repeat(10_000));
        assert!(error(&text).starts_with(expected), "{name}");
    }
}

#[test]
fn checksums() {
    let text = format!("pk({})", pub_hex(1));
    let sum = descriptor_checksum(&text);
    assert_eq!(sum.len(), 8);
    let mut out = FlatSigningProvider::new();
    let mut strict = |text: &str| parse(text, &MAIN, &mut out, /* require_checksum */ true);
    assert_eq!(strict(&format!("{text}#{sum}")).unwrap().len(), 1);
    let message = |result: Result<_, ParseError>| match result {
        Ok(_) => "parsed".to_owned(),
        Err(error) => error.message().to_owned(),
    };
    assert_eq!(message(strict(&text)), "Missing checksum");
    assert_eq!(
        message(strict(&format!("{text}#"))),
        "Expected 8 character checksum, not 0 characters"
    );
    assert_eq!(
        message(strict(&format!("{text}#{sum}#"))),
        "Multiple '#' symbols"
    );
    assert_eq!(
        message(strict(&format!("{text}#qqqqqqqq"))),
        format!("Provided checksum 'qqqqqqqq' does not match computed checksum '{sum}'")
    );
    // Bytes are counted, and what is not a descriptor character is said last.
    assert_eq!(
        message(strict("\u{e9}#\u{e9}\u{e9}")),
        "Expected 8 character checksum, not 4 characters"
    );
    assert_eq!(
        message(strict("\u{e9}#qqqqqqqq")),
        "Invalid characters in payload"
    );
    assert_eq!(
        message(strict("pk(\n)#qqqqqqqq")),
        "Invalid characters in payload"
    );

    // `GetDescriptorChecksum` (`core:src/script/descriptor.cpp:3011-3018`).
    assert_eq!(descriptor_checksum(&format!("{text}#{sum}")), sum);
    for bad in ["\u{e9}", "a#b", "a##", "a#qqqqqqqq"] {
        assert_eq!(descriptor_checksum(bad), "", "{bad}");
    }
}

/// What follows the parenthesis of a `musig()` and does not begin with `/` is not looked at
/// (`core:src/script/descriptor.cpp:2062-2134`).
#[test]
fn text_after_musig_is_ignored() {
    let (one, two) = (pub_hex(1), pub_hex(2));
    let (plain, _) = parse_one(&format!("tr(musig({one},{two}))"));
    for after in ["x", "*", " /0", "\u{27}", "h/1/2"] {
        let (odd, _) = parse_one(&format!("tr(musig({one},{two}){after})"));
        assert!(odd.to_string() == plain.to_string(), "{after}");
    }
}

/// The private keys of a text that does not parse are in the provider, as far as it was read.
#[test]
fn keys_of_a_failed_parse_stay() {
    let (parsed, keys) = parse_all(&fill("wsh(multi(2,W,S/0,nonsense))"));
    assert_eq!(
        parsed.unwrap_err().message(),
        "Multi: key 'nonsense' is not valid"
    );
    assert_eq!(keys.keys.len(), 2);
    // An extended key only after its path was read.
    let (parsed, keys) = parse_all(&fill("pk(S/nonsense)"));
    assert!(parsed.is_err() && keys.keys.is_empty());
    let (parsed, keys) = parse_all(&fill("pk(W)#00000000"));
    assert!(parsed.is_err() && keys.keys.is_empty());
}

/// A key or address of another chain is none.
#[test]
fn keys_are_of_one_chain() {
    let private = encode_secret(&key(1), &REGTEST).expose().to_owned();
    let text = format!("pk({private})");
    assert_eq!(error(&text), format!("pk(): key '{private}' is not valid"));
    let mut out = FlatSigningProvider::new();
    let parsed = parse(&text, &REGTEST, &mut out, false).unwrap();
    assert_eq!(parsed.len(), 1);
    assert_eq!(out.keys.len(), 1);
}

/// The branch for miniscript (`core:src/script/descriptor.cpp:2714-2796`).
#[test]
fn miniscript() {
    const ONLY: &str = "Miniscript expressions can only be used in wsh or tr.";
    const NEEDED: &str = "A function is needed within P2WSH";
    for (text, expected) in [
        // What is in an expression is read wherever it is.
        ("older(1)", ONLY),
        ("pk_k(K)", ONLY),
        ("1", ONLY),
        ("sh(and_v(v:pk(K),older(1)))", ONLY),
        ("sh(and_v(v:pk(X),older(1)))", ONLY),
        ("sh(and_v(pk(K),pk(K)))", ONLY),
        (
            "and_v(v:pk(U),older(1))",
            "Uncompressed keys are not allowed",
        ),
        (
            "sh(and_v(v:pk(U),older(1)))",
            "Uncompressed keys are not allowed",
        ),
        (
            "wsh(and_v(v:pk(U),older(1)))",
            "Uncompressed keys are not allowed",
        ),
        (
            "tr(K,and_v(v:pk(U),older(1)))",
            "Uncompressed keys are not allowed",
        ),
        ("wsh(and_v(v:pk(X),older(1)))", "Pubkey '$X' is invalid"),
        ("wsh(and_v(v:pk(aa),older(1)))", "Pubkey 'aa' is invalid"),
        (
            "wsh(and_v(v:multi(1,K,aa),older(1)))",
            "Pubkey 'aa' is invalid",
        ),
        ("wsh(thresh(1,pk(K),s:pkh(K/1)))", "key '$K' is not valid"),
        // The text is read from the left.
        ("wsh(and_v(v:pk(aa),nothing))", "Pubkey 'aa' is invalid"),
        ("wsh(and_v(nothing,pk(aa)))", NEEDED),
        // No miniscript.
        ("wsh(and_v(v:pk(K),nothing))", NEEDED),
        ("wsh(and_v(v:pk(K),older(0)))", NEEDED),
        ("wsh(and_v(v:pk(K),older(2147483648)))", NEEDED),
        ("wsh(and_v(v:multi(3,K,W),older(1)))", NEEDED),
        ("wsh(and_v(v:multi_a(1,K),older(1)))", NEEDED),
        ("wsh(and_v(v:sortedmulti(1,K),older(1)))", NEEDED),
        ("wsh(q:pk(K))", NEEDED),
        ("sh(nothing)", "A function is needed within P2SH"),
        ("nothing", "'nothing' is not a valid descriptor function"),
        (
            "tr(X,and_v(v:multi(1,K),older(1)))",
            "'and_v(v:multi(1,$K),older(1))' is not a valid descriptor function",
        ),
        // Of no type, or too much for its type.
        ("wsh(and_v(pk(K),pk(W)))", "and_v(pk($K),pk($V)) is invalid"),
        (
            "wsh(and_v(v:pk(K),and_b(pk(P),pk(P))))",
            "and_b(pk($P),pk($P)) is invalid",
        ),
        // Not for the top.
        ("wsh(pk_k(K))", "pk_k($K) is not sane"),
        ("wsh(pk_h(K))", "pk_h($K) is not sane"),
        ("tr(K,pk_h(X))", "pk_h($X) is not sane"),
        ("wsh(v:pk(K))", "v:pk($K) is not sane"),
        // No signature.
        ("wsh(1)", "1 is not sane: witnesses without signature exist"),
        (
            "wsh(older(1))",
            "older(1) is not sane: witnesses without signature exist",
        ),
        (
            "tr(X,{pk(X),older(1)})",
            "older(1) is not sane: witnesses without signature exist",
        ),
        (
            "wsh(or_d(pk(K),older(1)))",
            "or_d(pk($K),older(1)) is not sane: witnesses without signature exist",
        ),
        // Malleable, which is said first.
        (
            "wsh(and_v(v:pk(K),or_i(older(1),after(1))))",
            "or_i(older(1),after(1)) is not sane: malleable witnesses exist",
        ),
        (
            "wsh(or_i(older(1),after(1)))",
            "or_i(older(1),after(1)) is not sane: malleable witnesses exist",
        ),
        // Blocks and seconds.
        (
            "wsh(and_v(v:pk(K),and_v(v:older(1),older(4194305))))",
            "and_v(v:older(1),older(4194305)) is not sane: contains mixes of timelocks expressed in blocks and seconds",
        ),
        (
            "wsh(and_v(v:after(1),and_v(v:pk(K),after(500000000))))",
            "and_v(v:after(1),and_v(v:pk($K),after(500000000))) is not sane: contains mixes of timelocks expressed in blocks and seconds",
        ),
        // The same key twice, of which the public text is printed.
        (
            "wsh(and_v(v:pk(W),pk(W)))",
            "and_v(v:pk($V),pk($V)) is not sane: contains duplicate public keys",
        ),
        (
            "wsh(and_v(v:pk(W),pk([01234567/1h]W)))",
            "and_v(v:pk($V),pk([01234567/1h]$V)) is not sane: contains duplicate public keys",
        ),
        (
            "tr(X,and_v(v:pk(02X),pk(X)))",
            "and_v(v:pk(02$X),pk($X)) is not sane: contains duplicate public keys",
        ),
        // Of multipath keys the first ones, and before their number is looked at.
        (
            "wsh(and_v(v:pk(P/<0;1>),pk(P/<0;1;2>)))",
            "and_v(v:pk($P/0),pk($P/0)) is not sane: contains duplicate public keys",
        ),
        (
            "wsh(and_v(v:pk(P/<0;1>),pk(S/<0;1;2>)))",
            "Miniscript: Multipath derivation paths have mismatched lengths",
        ),
        // Never satisfied.
        ("wsh(0)", "0 is not satisfiable"),
        ("tr(X,0)", "0 is not satisfiable"),
        (
            "wsh(and_v(v:pk(K),0))",
            "and_v(v:pk($K),0) is not satisfiable",
        ),
    ] {
        assert_eq!(error(&fill(text)), fill_error(expected), "{text}");
    }
    for (text, count) in [
        ("wsh(and_v(v:pk(K),older(1)))", 1),
        ("wsh(c:pk_k(K))", 1),
        ("tr(K,pkh(K))", 1),
        ("tr(K,{pk(X),and_v(v:pk(K),older(1))})", 1),
        ("wsh(and_v(v:pk(P/<0;1>),pk(S/<2;3>)))", 2),
        ("wsh(and_v(v:pk(P/<0;1;2>),pk(W)))", 3),
        // Compared with the first byte, which a tapscript does not have.
        ("tr(X,and_v(v:pk(03X),pk(X)))", 1),
        // Only the first paths are compared.
        ("wsh(and_v(v:pk(P/<0;1>),pk(P/<2;1>)))", 2),
    ] {
        let (parsed, _) = parse_all(&fill(text));
        assert_eq!(parsed.map(|list| list.len()).ok(), Some(count), "{text}");
    }
}

/// Keys that cannot be derived are compared by their texts, and those that can by the key
/// (`core:src/script/descriptor.cpp:2287-2302`).
#[test]
fn duplicates_of_hardened_keys() {
    let text = |a: &str, b: &str| format!("wsh(and_v(v:pk({a}),pk({b})))");
    let good = |a: &str, b: &str| parse_all(&fill(&text(a, b))).0.is_ok();
    assert!(!good("P/1h", "P/1h"));
    assert!(good("P/1h", "P/2h"));
    // The same key, with another text.
    assert!(good("P/1h", "P/1'"));
    assert!(!good("P/1", "P/1"));
    assert!(!good("P/1/*", "P/1/0"));
    assert!(good("P/1/*", "P/1/1"));
    // Derivable with a private key in the text, which may come after it.
    let (public, private) = (xpub(4), xprv(4));
    for (a, b) in [
        (&private, &private),
        (&private, &public),
        (&public, &private),
    ] {
        assert_eq!(
            error(&text(&format!("{a}/1h"), &format!("{b}/1'"))),
            format!(
                "and_v(v:pk({public}/1h),pk({public}/1')) is not sane: contains duplicate public keys"
            )
        );
    }
}

/// Scripts at the limits of their context (`core:src/script/miniscript.h:249-292`).
#[test]
fn miniscript_resources() {
    // Each `n` is an opcode, and the signature check is one.
    let wrapped = |count: usize| format!("wsh({}:pk({}))", "n".repeat(count), pub_hex(1));
    assert!(parse_all(&wrapped(200)).0.is_ok());
    for count in [201, 300] {
        // The smallest expression with too many is named.
        assert_eq!(
            error(&wrapped(count)),
            format!(
                "{}:pk({}) is not sane: needs witnesses that may exceed resource limits",
                "n".repeat(201),
                pub_hex(1)
            )
        );
    }
    // A witness script of 3600 bytes.
    assert!(error(&wrapped(3565)).ends_with("exceed resource limits"));
    assert_eq!(error(&wrapped(3566)), "A function is needed within P2WSH");
    // There is no limit of opcodes in a tapscript.
    let leaf = format!("tr({0},{1}:pk({0}))", x_only_hex(1), "n".repeat(5_000));
    assert!(parse_all(&leaf).0.is_ok());
}
