//! The sizes coin selection asks for. The expected numbers are Core's formulas
//! (`core:src/script/descriptor.cpp:1216-1530`, `:1597-1607`, `:1764-1777`, `:1807-1817`; `core:src/script/miniscript.h:1057-1244`)
//! worked out by hand.

use rbw_keys::params::MAIN;
use rbw_keys::{Destination, key_io::encode_destination};

use crate::material::{parse_one, pub_hex, pub_key, uncompressed, wif, x_only_hex, xpub};

/// The script's size, the weights of the greatest satisfaction with a 72 and with a 71 byte signature, and its elements.
type Sizes = (Option<i64>, Option<i64>, Option<i64>, Option<i64>);

fn sizes(text: &str) -> Sizes {
    let (descriptor, _) = parse_one(text);
    (
        descriptor.script_size(),
        descriptor.max_satisfaction_weight(true),
        descriptor.max_satisfaction_weight(false),
        descriptor.max_satisfaction_elems(),
    )
}

#[test]
fn known_sizes() {
    let all = |script, high, low, elems| (Some(script), Some(high), Some(low), Some(elems));
    let hex = pub_hex(1);
    let (two, three) = (pub_hex(2), pub_hex(3));
    let long = rbw_coreutil::hex_str(uncompressed(1).pub_key().as_bytes());
    let x = x_only_hex(1);
    for (text, expected) in [
        (format!("pk({hex})"), all(35, 73 * 4, 72 * 4, 1)),
        (format!("pk({long})"), all(67, 73 * 4, 72 * 4, 1)),
        (format!("pk({})", xpub(1)), all(35, 73 * 4, 72 * 4, 1)),
        (format!("pkh({hex})"), all(25, 107 * 4, 106 * 4, 2)),
        (format!("pkh({long})"), all(25, 139 * 4, 138 * 4, 2)),
        (format!("wpkh({hex})"), all(22, 107, 106, 2)),
        (
            format!("multi(1,{hex},{two},{three})"),
            all(105, 74 * 4, 73 * 4, 2),
        ),
        (
            format!("sortedmulti(2,{hex},{long})"),
            all(103, 147 * 4, 145 * 4, 3),
        ),
        // The redeem script, its push, and what satisfies it.
        (
            format!("sh(pkh({hex}))"),
            all(23, 26 * 4 + 107 * 4, 26 * 4 + 106 * 4, 3),
        ),
        (
            format!("sh(wpkh({hex}))"),
            all(23, 23 * 4 + 107, 23 * 4 + 106, 3),
        ),
        (
            format!("sh(multi(2,{hex},{two}))"),
            all(23, 72 * 4 + 147 * 4, 72 * 4 + 145 * 4, 4),
        ),
        (
            format!("wsh(multi(2,{hex},{two}))"),
            all(34, 1 + 71 + 147, 1 + 71 + 145, 4),
        ),
        (
            format!("sh(wsh(multi(2,{hex},{two})))"),
            all(23, 35 * 4 + 219, 35 * 4 + 217, 5),
        ),
        (
            format!("wsh(pk({hex}))"),
            all(34, 1 + 35 + 73, 1 + 35 + 72, 2),
        ),
        // Miniscript counts on 72 byte signatures in both columns.
        (
            format!("wsh(and_v(v:pk({hex}),older(144)))"),
            all(34, 1 + 39 + 73, 1 + 39 + 73, 2),
        ),
        (
            format!("sh(wsh(and_v(v:pk({hex}),older(144))))"),
            all(23, 35 * 4 + 113, 35 * 4 + 113, 3),
        ),
        (
            format!("wsh(and_v(v:multi(2,{hex},{two}),older(16)))"),
            all(34, 1 + 73 + 147, 1 + 73 + 147, 4),
        ),
        (
            format!("wsh(and_v(v:pk({hex}),sha256({})))", "5a".repeat(32)),
            all(34, 1 + 74 + 106, 1 + 74 + 106, 3),
        ),
        // The longest witness is that of the first two keys, the one with most elements that of the last.
        (
            format!("wsh(andor(pk({hex}),pk({two}),pkh({three})))"),
            all(34, 1 + 98 + 146, 1 + 98 + 146, 4),
        ),
        (
            format!("tr({x},and_v(v:pk({}),older(144)))", x_only_hex(2)),
            all(34, 66, 66, 1),
        ),
        (format!("tr({x})"), all(34, 66, 66, 1)),
        (format!("tr({x},pk({}))", x_only_hex(2)), all(34, 66, 66, 1)),
        (format!("rawtr({x})"), all(34, 66, 66, 1)),
        (format!("combo({hex})"), (None, None, None, None)),
        (format!("unused({hex})"), (None, None, None, None)),
        ("raw(51ae00)".to_owned(), (Some(3), None, None, None)),
        (
            format!(
                "addr({})",
                encode_destination(&Destination::pub_key_hash(&pub_key(1)), &MAIN)
            ),
            (Some(25), None, None, None),
        ),
    ] {
        assert_eq!(sizes(&text), expected, "{text}");
    }
}

/// The compact size in front of a witness script has three bytes from 253 on.
#[test]
fn long_witness_script() {
    for (keys, script) in [(7u8, 241i64), (8, 275), (17, 582)] {
        let list: Vec<String> = (1..=keys).map(pub_hex).collect();
        let (script_size, high, _low, elems) = sizes(&format!("wsh(multi(1,{}))", list.join(",")));
        let prefix = if script < 253 { 1 } else { 3 };
        assert_eq!(script_size, Some(34));
        assert_eq!(high, Some(prefix + script + 74));
        assert_eq!(elems, Some(3));
    }
}

/// A private key gives the same as its public key.
#[test]
fn private_keys_change_nothing() {
    for form in ["pk", "pkh", "wpkh", "tr", "combo"] {
        let private = format!("{form}({})", wif(1));
        let public = match form {
            "tr" => format!("tr({})", x_only_hex(1)),
            _ => format!("{form}({})", pub_hex(1)),
        };
        assert_eq!(sizes(&private), sizes(&public), "{form}");
    }
}
