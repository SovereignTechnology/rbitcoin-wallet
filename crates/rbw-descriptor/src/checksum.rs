//! The checksum after `#`: `core:src/script/descriptor.cpp:54-171`, `:2960-2992`, `:3011-3018`.

use crate::parse::Message;

/// The characters of a descriptor (`core:src/script/descriptor.cpp:139-142`).
const INPUT_CHARSET: &[u8; 95] = b"0123456789()[],'/*abcdefgh@:$%{}\
IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~\
ijklmnopqrstuvwxyzABCDEFGH`#\"\\ ";

/// The characters of a checksum (`core:src/script/descriptor.cpp:145`), those of bech32.
const CHECKSUM_CHARSET: [char; 32] = [
    'q', 'p', 'z', 'r', 'y', '9', 'x', '8', 'g', 'f', '2', 't', 'v', 'd', 'w', '0', 's', '3', 'j',
    'n', '5', '4', 'k', 'h', 'c', 'e', '6', 'm', 'u', 'a', '7', 'l',
];

/// `PolyMod` (`core:src/script/descriptor.cpp:112-122`).
fn poly_mod(value: u64, symbol: u64) -> u64 {
    let top = value >> 35;
    let mut out = ((value & 0x7_ffff_ffff) << 5) ^ symbol;
    for (bit, generator) in [
        (1, 0xf5_dee5_1989),
        (2, 0xa9_fdca_3312),
        (4, 0x1b_ab10_e32d),
        (8, 0x37_06b1_677a),
        (16, 0x64_4d62_6ffd),
    ] {
        if top & bit != 0 {
            out ^= generator;
        }
    }
    out
}

/// `DescriptorChecksum` (`core:src/script/descriptor.cpp:124-169`): the eight characters. `None`, where Core's is empty, for
/// a text with a character that has no place in a descriptor.
pub(crate) fn checksum(text: &str) -> Option<String> {
    let mut value = 1u64;
    let mut class = 0u64;
    let mut class_count = 0u8;
    for byte in text.bytes() {
        let position = INPUT_CHARSET.iter().position(|&symbol| symbol == byte)?;
        let position = u64::try_from(position).ok()?;
        // A symbol for the position inside the group, for every character.
        value = poly_mod(value, position & 31);
        // And one for the groups of every three.
        class = class * 3 + (position >> 5);
        class_count += 1;
        if class_count == 3 {
            value = poly_mod(value, class);
            class = 0;
            class_count = 0;
        }
    }
    if class_count > 0 {
        value = poly_mod(value, class);
    }
    for _ in 0..8 {
        value = poly_mod(value, 0);
    }
    value ^= 1;
    (0..8)
        .map(|index| {
            let symbol = usize::try_from((value >> (5 * (7 - index))) & 31).ok()?;
            CHECKSUM_CHARSET.get(symbol).copied()
        })
        .collect()
}

/// `CheckChecksum` (`core:src/script/descriptor.cpp:2960-2992`): the text before the `#`, and its checksum. The errors are
/// Core's texts; one quotes the checksum it was given.
pub(crate) fn check_checksum(
    text: &str,
    require_checksum: bool,
) -> Result<(&str, String), Message> {
    let mut parts = text.split('#');
    let payload = parts.next().unwrap_or_default();
    let given = parts.next();
    if parts.next().is_some() {
        return Err(Message::from("Multiple '#' symbols".to_owned()));
    }
    match given {
        None if require_checksum => return Err(Message::from("Missing checksum".to_owned())),
        Some(given) if given.len() != 8 => {
            return Err(Message::from(format!(
                "Expected 8 character checksum, not {} characters",
                given.len()
            )));
        }
        _ => {}
    }
    let Some(computed) = checksum(payload) else {
        return Err(Message::from("Invalid characters in payload".to_owned()));
    };
    if let Some(given) = given
        && given != computed
    {
        return Err(Message::from(format!(
            "Provided checksum '{given}' does not match computed checksum '{computed}'"
        )));
    }
    Ok((payload, computed))
}

/// `GetDescriptorChecksum` (`core:src/script/descriptor.cpp:3011-3018`): the checksum of a descriptor with or without one.
/// Empty when the text has a wrong checksum, or a character that has no place in a descriptor. The rest is not looked at.
pub fn descriptor_checksum(descriptor: &str) -> String {
    check_checksum(descriptor, /* require_checksum */ false)
        .map(|(_payload, computed)| computed)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn charset() {
        let mut sorted = *INPUT_CHARSET;
        sorted.sort_unstable();
        // Every printable ASCII character, once.
        assert_eq!(sorted.to_vec(), (b' '..=b'~').collect::<Vec<u8>>());
        assert_eq!(checksum("\n"), None);
        assert_eq!(checksum("a\u{e9}"), None);
        assert_eq!(checksum("\0"), None);
        // Core's `AddChecksum` of an empty text, and the first characters of each group (nothing is special there).
        assert_eq!(checksum("").map(|text| text.len()), Some(8));
    }

    /// Any change of one character changes the checksum.
    #[test]
    fn one_error_is_found() {
        let text = b"sh(multi(2,[00000000/111'/222]a/1,b/0))";
        let good = descriptor_checksum(std::str::from_utf8(text).unwrap());
        assert_eq!(good.len(), 8);
        for position in 0..text.len() {
            for &symbol in INPUT_CHARSET {
                let mut changed = *text;
                changed[position] = symbol;
                let changed = std::str::from_utf8(&changed).unwrap();
                let same = changed.as_bytes() == text;
                if symbol != b'#' {
                    assert_eq!(descriptor_checksum(changed) == good, same);
                }
            }
        }
    }

    #[test]
    fn texts() {
        fn message(text: &str, require: bool) -> Result<(&str, String), String> {
            check_checksum(text, require).map_err(|message| message.as_str().to_owned())
        }
        let sum = descriptor_checksum("raw()");
        let whole = format!("raw()#{sum}");
        assert_eq!(message(&whole, true), Ok(("raw()", sum.clone())));
        assert_eq!(message("raw()", false), Ok(("raw()", sum.clone())));
        assert_eq!(message("raw()", true), Err("Missing checksum".to_owned()));
        assert_eq!(
            message("raw()#", true),
            Err("Expected 8 character checksum, not 0 characters".to_owned())
        );
        assert_eq!(
            message(&format!("{whole}x"), true),
            Err("Expected 8 character checksum, not 9 characters".to_owned())
        );
        assert_eq!(
            message("raw()##", false),
            Err("Multiple '#' symbols".to_owned())
        );
        assert_eq!(
            message("raw(\n)#12345678", false),
            Err("Invalid characters in payload".to_owned())
        );
        assert_eq!(
            message("raw()#qqqqqqqq", false),
            Err(format!(
                "Provided checksum 'qqqqqqqq' does not match computed checksum '{sum}'"
            ))
        );
        assert_eq!(descriptor_checksum("raw()#qqqqqqqq"), "");
    }
}
